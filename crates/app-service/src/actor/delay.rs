use super::*;
use tokio::sync::Semaphore;

pub const DEFAULT_DELAY_CONCURRENCY: usize = 10;
pub const MAX_DELAY_CONCURRENCY: usize = 32;
pub(crate) const DELAY_BG_SLOT: usize = 1;
const DELAY_BATCH_FLUSH_INTERVAL: Duration = Duration::from_millis(80);
const DELAY_BATCH_FLUSH_COUNT: usize = 8;

pub(crate) fn is_delay_command(command: &AppCommand) -> bool {
    matches!(
        command,
        AppCommand::TestNodeDelay { .. }
            | AppCommand::TestGroupDelay { .. }
            | AppCommand::TestNodesDelay { .. }
    )
}

pub(crate) fn sanitize_delay_test_url(raw: &str) -> String {
    match url::Url::parse(raw.trim()) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            parsed.set_query(None);
            parsed.set_fragment(None);
            parsed.to_string()
        }
        Err(_) => redact_text(raw.trim(), &[]),
    }
}

pub(crate) fn dedup_delay_nodes(nodes: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        let trimmed = node.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub(crate) fn is_builtin_non_probe_node(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
    )
}

#[derive(Debug, Clone)]
pub(crate) struct DelayNodeOutcomeEntry {
    pub(crate) name: String,
    pub(crate) delay_ms: Option<u32>,
    pub(crate) mark_tested: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct DelayBatchUpdate {
    pub(crate) task_id: u64,
    pub(crate) gen_at_start: Option<String>,
    pub(crate) test_url_display: String,
    pub(crate) tested_at_unix: i64,
    pub(crate) items: Vec<DelayNodeOutcomeEntry>,
    pub(crate) started_nodes: Vec<String>,
    pub(crate) finished_nodes: Vec<String>,
    pub(crate) progress: Option<DelayProbeSnapshot>,
}

enum WorkerEvent {
    Started(String),
    Finished {
        name: String,
        delay_ms: Option<u32>,
        mark_tested: bool,
        usable: bool,
        system_error: bool,
    },
}

pub(crate) struct NodesDelayFinalPayload {
    pub(crate) label: String,
    pub(crate) test_url_display: String,
    pub(crate) tested_at_unix: i64,
    pub(crate) gen_at_start: Option<String>,
    pub(crate) total: usize,
    pub(crate) tested: usize,
    pub(crate) available: usize,
    pub(crate) timed_out: usize,
    pub(crate) failed: usize,
    pub(crate) cancelled: bool,
    pub(crate) remaining_items: Vec<DelayNodeOutcomeEntry>,
}

impl ActorState {
    pub(crate) async fn prepare_delay_probe_with_expected(
        &mut self,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
        expected_status: Option<String>,
    ) -> Result<
        (
            Arc<dyn CoreBackend>,
            String,
            u32,
            Option<String>,
            Option<String>,
        ),
        AppError,
    > {
        let core_ref = self.ensure_core_backend().await?;
        let status = core_ref.status();
        if !matches!(status.state, CoreState::Running { .. }) {
            return Err(AppError::new(
                AppErrorKind::CoreNotRunning,
                "cannot test delay while the core is not running",
            ));
        }
        let gen_at_start = status_core_generation(&status);
        let url = test_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| self.storage.settings.test_url.clone());
        let url_valid = url::Url::parse(&url).ok().is_some_and(|parsed| {
            matches!(parsed.scheme(), "http" | "https")
                && parsed.host_str().is_some()
                && parsed.username().is_empty()
                && parsed.password().is_none()
                && parsed.fragment().is_none()
        });
        if !url_valid {
            return Err(AppError::new(
                AppErrorKind::SettingsInvalid,
                "延迟测试 URL 必须是有效的 http:// 或 https:// 地址（不含凭据或片段）",
            ));
        }
        let expected = match expected_status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let validated = service_ipc::route::validate_expected_status(raw)
                    .map_err(|e| AppError::new(AppErrorKind::SettingsInvalid, e.message))?;
                Some(validated)
            }
            None => None,
        };
        let timeout = timeout_ms
            .unwrap_or(self.storage.settings.test_timeout_ms)
            .clamp(
                service_ipc::route::MIN_DELAY_TIMEOUT_MS,
                service_ipc::route::MAX_DELAY_TIMEOUT_MS,
            );
        Ok((core_ref, url, timeout, expected, gen_at_start))
    }

    pub(crate) fn set_nodes_delay_batch_in_snapshot(
        &mut self,
        items: &[DelayNodeOutcomeEntry],
        test_url_display: &str,
        tested_at_unix: i64,
    ) {
        if items.is_empty() {
            return;
        }
        let mut updates: HashMap<&str, Option<u32>> = HashMap::with_capacity(items.len());
        for item in items {
            if item.mark_tested {
                self.selection.tested_nodes.insert(item.name.clone());
                updates.insert(item.name.as_str(), item.delay_ms);
            }
        }
        if updates.is_empty() {
            return;
        }
        let proxies = Arc::make_mut(&mut self.snapshot.proxies);
        for (&name, &delay) in &updates {
            proxies.delays.insert(name.to_string(), delay);
            proxies.delay_meta.insert(
                name.to_string(),
                NodeDelayMeta {
                    test_url: test_url_display.to_string(),
                    tested_at_unix,
                },
            );
        }
        for group in &mut proxies.groups {
            for node in &mut group.nodes {
                if let Some(&delay) = updates.get(node.name.as_str()) {
                    node.delay_ms = delay;
                    node.tested = true;
                }
            }
        }
    }

    pub(crate) fn record_node_delay_meta(&mut self, name: &str, test_url_display: &str) {
        let proxies = Arc::make_mut(&mut self.snapshot.proxies);
        proxies.delay_meta.insert(
            name.to_string(),
            NodeDelayMeta {
                test_url: test_url_display.to_string(),
                tested_at_unix: now_unix_seconds(),
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_nodes_delay_background(
        &mut self,
        task_id: u64,
        label: String,
        nodes: Vec<String>,
        test_url: Option<String>,
        timeout_ms: Option<u32>,
        expected_status: Option<String>,
        concurrency: Option<usize>,
        show_progress: bool,
        done_tx: async_channel::Sender<BgTaskDone>,
        task_cancel: CancellationToken,
    ) -> PreparedBg {
        let (core, url, timeout, expected, gen_at_start) = match self
            .prepare_delay_probe_with_expected(test_url, timeout_ms, expected_status)
            .await
        {
            Ok(v) => v,
            Err(err) => return PreparedBg::Done(Err(err)),
        };

        let unique_nodes = dedup_delay_nodes(&nodes);
        let test_url_display = sanitize_delay_test_url(&url);
        if unique_nodes.is_empty() {
            return PreparedBg::Done(Ok(CommandOutcome::NodesDelayTested(NodesDelayResult {
                label,
                total: 0,
                tested: 0,
                available: 0,
                timed_out: 0,
                failed: 0,
                cancelled: false,
                core_generation: gen_at_start.unwrap_or_default(),
                test_url: test_url_display,
            })));
        }

        let total = unique_nodes.len();
        let effective_concurrency = concurrency
            .unwrap_or(DEFAULT_DELAY_CONCURRENCY)
            .clamp(1, MAX_DELAY_CONCURRENCY)
            .min(total);
        if show_progress {
            self.snapshot.busy.delay_probe = Some(DelayProbeSnapshot {
                label: label.clone(),
                finished: 0,
                total,
                available: 0,
                timed_out: 0,
                current_target: unique_nodes.first().cloned(),
                test_url: test_url_display.clone(),
                is_group_probe: false,
            });
        } else if total == 1 {
            self.snapshot
                .busy
                .testing_nodes
                .insert(unique_nodes[0].clone());
        }
        self.publish();

        let progress_tx = self.polling.delay_progress_tx.clone();
        let gen_for_slot = gen_at_start.clone();
        let join = tokio::spawn(async move {
            let semaphore = Arc::new(Semaphore::new(effective_concurrency));
            let (ev_tx, mut ev_rx) =
                tokio::sync::mpsc::channel::<WorkerEvent>((effective_concurrency * 4).max(16));
            let worker_cancel = task_cancel.clone();
            let spawner_nodes = unique_nodes;
            let spawner_core = core.clone();
            let spawner_url = url.clone();
            let spawner_expected = expected.clone();
            let spawner_tx = ev_tx.clone();

            let spawner = tokio::spawn(async move {
                let mut workers = Vec::with_capacity(spawner_nodes.len());
                for node in spawner_nodes {
                    let permit = tokio::select! {
                        biased;
                        _ = worker_cancel.cancelled() => break,
                        res = semaphore.clone().acquire_owned() => match res {
                            Ok(permit) => permit,
                            Err(_) => break,
                        },
                    };
                    if worker_cancel.is_cancelled() {
                        drop(permit);
                        break;
                    }
                    let core = spawner_core.clone();
                    let url = spawner_url.clone();
                    let expected = spawner_expected.clone();
                    let tx = spawner_tx.clone();
                    let cancel = worker_cancel.clone();
                    workers.push(tokio::spawn(async move {
                        let _permit = permit;
                        let _ = tx.send(WorkerEvent::Started(node.clone())).await;
                        let probe = tokio::select! {
                            biased;
                            _ = cancel.cancelled() => return,
                            res = core.delay_test_with_expected(
                                &node,
                                &url,
                                timeout,
                                expected.as_deref(),
                            ) => res,
                        };
                        let (delay_ms, mark_tested, usable, system_error) = match probe {
                            Ok(outcome) => {
                                let usable = outcome.usable
                                    && outcome.delay_ms != 0
                                    && outcome.delay_ms < timeout;
                                let delay_ms = if usable { Some(outcome.delay_ms) } else { None };
                                (delay_ms, true, usable, false)
                            }
                            Err(err) if is_expected_node_probe_failure(&err) => {
                                (None, true, false, false)
                            }
                            Err(SupervisorError::Cancelled) => return,
                            Err(_) => (None, false, false, true),
                        };
                        let _ = tx
                            .send(WorkerEvent::Finished {
                                name: node,
                                delay_ms,
                                mark_tested,
                                usable,
                                system_error,
                            })
                            .await;
                    }));
                }
                for handle in workers {
                    let _ = handle.await;
                }
            });
            drop(ev_tx);

            let mut flush_tick = tokio::time::interval(DELAY_BATCH_FLUSH_INTERVAL);
            flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Consume the immediate first tick so initial flush waits one window or count threshold.
            let _ = flush_tick.tick().await;

            let mut finished = 0usize;
            let mut available = 0usize;
            let mut timed_out = 0usize;
            let mut failed = 0usize;
            let mut current_target: Option<String> = None;
            let mut batch_items: Vec<DelayNodeOutcomeEntry> = Vec::new();
            let mut batch_started: Vec<String> = Vec::new();
            let mut batch_finished: Vec<String> = Vec::new();
            let mut all_unflushed: Vec<DelayNodeOutcomeEntry> = Vec::new();
            let mut cancelled = false;

            loop {
                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => {
                        cancelled = true;
                        break;
                    }
                    maybe_ev = ev_rx.recv() => {
                        match maybe_ev {
                            Some(WorkerEvent::Started(name)) => {
                                current_target = Some(name.clone());
                                batch_started.push(name);
                            }
                            Some(WorkerEvent::Finished {
                                name,
                                delay_ms,
                                mark_tested,
                                usable,
                                system_error,
                            }) => {
                                finished += 1;
                                if usable {
                                    available += 1;
                                } else if system_error {
                                    failed += 1;
                                } else {
                                    timed_out += 1;
                                }
                                current_target = Some(name.clone());
                                batch_finished.push(name.clone());
                                if mark_tested {
                                    let entry = DelayNodeOutcomeEntry {
                                        name,
                                        delay_ms,
                                        mark_tested,
                                    };
                                    batch_items.push(entry.clone());
                                    all_unflushed.push(entry);
                                }
                                if batch_items.len() >= DELAY_BATCH_FLUSH_COUNT {
                                    let update = DelayBatchUpdate {
                                        task_id,
                                        gen_at_start: gen_at_start.clone(),
                                        test_url_display: test_url_display.clone(),
                                        tested_at_unix: now_unix_seconds(),
                                        items: std::mem::take(&mut batch_items),
                                        started_nodes: std::mem::take(&mut batch_started),
                                        finished_nodes: std::mem::take(&mut batch_finished),
                                        progress: show_progress.then(|| DelayProbeSnapshot {
                                            label: label.clone(),
                                            finished,
                                            total,
                                            available,
                                            timed_out,
                                            current_target: current_target.clone(),
                                            test_url: test_url_display.clone(),
                                            is_group_probe: false,
                                        }),
                                    };
                                    if progress_tx.try_send(update).is_ok() {
                                        all_unflushed.clear();
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                    _ = flush_tick.tick() => {
                        if !batch_items.is_empty()
                            || !batch_started.is_empty()
                            || !batch_finished.is_empty()
                        {
                            let update = DelayBatchUpdate {
                                task_id,
                                gen_at_start: gen_at_start.clone(),
                                test_url_display: test_url_display.clone(),
                                tested_at_unix: now_unix_seconds(),
                                items: std::mem::take(&mut batch_items),
                                started_nodes: std::mem::take(&mut batch_started),
                                finished_nodes: std::mem::take(&mut batch_finished),
                                progress: show_progress.then(|| DelayProbeSnapshot {
                                    label: label.clone(),
                                    finished,
                                    total,
                                    available,
                                    timed_out,
                                    current_target: current_target.clone(),
                                    test_url: test_url_display.clone(),
                                    is_group_probe: false,
                                }),
                            };
                            if progress_tx.try_send(update).is_ok() {
                                all_unflushed.clear();
                            }
                        }
                    }
                }
            }

            if cancelled {
                spawner.abort();
            } else {
                let _ = spawner.await;
            }

            let _ = done_tx
                .send(BgTaskDone {
                    task_id,
                    outcome: BgOutcome::NodesDelay(NodesDelayFinalPayload {
                        label,
                        test_url_display,
                        tested_at_unix: now_unix_seconds(),
                        gen_at_start,
                        total,
                        tested: finished,
                        available,
                        timed_out,
                        failed,
                        cancelled,
                        remaining_items: all_unflushed,
                    }),
                })
                .await;
        });

        PreparedBg::Ready {
            join,
            core_generation: gen_for_slot,
        }
    }

    pub(crate) fn apply_delay_batch_update(&mut self, update: DelayBatchUpdate) {
        let active_matches = self.polling.bg_slots[DELAY_BG_SLOT]
            .as_ref()
            .is_some_and(|t| t.id == update.task_id);
        if !active_matches {
            return;
        }
        let current_gen = self
            .host
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        if update.gen_at_start.is_none() || update.gen_at_start != current_gen {
            return;
        }
        for started in &update.started_nodes {
            self.snapshot.busy.testing_nodes.insert(started.clone());
        }
        for finished in &update.finished_nodes {
            self.snapshot.busy.testing_nodes.remove(finished);
        }
        self.set_nodes_delay_batch_in_snapshot(
            &update.items,
            &update.test_url_display,
            update.tested_at_unix,
        );
        if let Some(progress) = update.progress {
            self.snapshot.busy.delay_probe = Some(progress);
        }
        self.publish();
    }

    pub(crate) fn apply_nodes_delay_outcome(
        &mut self,
        payload: NodesDelayFinalPayload,
    ) -> Result<NodesDelayResult, AppError> {
        let gen_after = self
            .host
            .core
            .as_ref()
            .and_then(|c| status_core_generation(&c.status()));
        if payload.gen_at_start.is_some() && payload.gen_at_start == gen_after {
            self.set_nodes_delay_batch_in_snapshot(
                &payload.remaining_items,
                &payload.test_url_display,
                payload.tested_at_unix,
            );
        }
        self.snapshot.busy.testing_nodes.clear();
        self.snapshot.busy.delay_probe = None;
        Ok(NodesDelayResult {
            label: payload.label,
            total: payload.total,
            tested: payload.tested,
            available: payload.available,
            timed_out: payload.timed_out,
            failed: payload.failed,
            cancelled: payload.cancelled,
            core_generation: payload.gen_at_start.unwrap_or_default(),
            test_url: payload.test_url_display,
        })
    }

    pub(crate) fn cancel_delay_tests_inner(&mut self) -> (bool, usize) {
        let mut cancelled_active = false;
        let current_progress = self.snapshot.busy.delay_probe.take();
        if let Some(task) = self.polling.bg_slots[DELAY_BG_SLOT].take() {
            cancelled_active = true;
            task.cancel.cancel();
            task.join.abort();
            self.clear_busy_for(&task.env.command, task.env.selection_seq);
            let op_seq = task.env.op_seq.unwrap_or(0);
            let outcome = match &task.env.command {
                AppCommand::TestNodesDelay {
                    label,
                    nodes,
                    test_url,
                    ..
                } => {
                    let total = current_progress
                        .as_ref()
                        .map_or_else(|| dedup_delay_nodes(nodes).len(), |p| p.total);
                    let tested = current_progress.as_ref().map_or(0, |p| p.finished);
                    let available = current_progress.as_ref().map_or(0, |p| p.available);
                    let timed_out = current_progress.as_ref().map_or(0, |p| p.timed_out);
                    let url_disp = current_progress
                        .as_ref()
                        .map(|p| p.test_url.clone())
                        .unwrap_or_else(|| {
                            sanitize_delay_test_url(
                                test_url
                                    .as_deref()
                                    .unwrap_or(&self.storage.settings.test_url),
                            )
                        });
                    Ok(CommandOutcome::NodesDelayTested(NodesDelayResult {
                        label: label.clone(),
                        total,
                        tested,
                        available,
                        timed_out,
                        failed: tested.saturating_sub(available + timed_out),
                        cancelled: true,
                        core_generation: task.core_generation.unwrap_or_default(),
                        test_url: url_disp,
                    }))
                }
                _ => Err(AppError::new(
                    AppErrorKind::DelayTestFailed,
                    "延迟测试已取消",
                )),
            };
            send_envelope_completion(task.env, op_seq, outcome);
        }

        let mut dropped_queued = 0usize;
        let mut kept = VecDeque::new();
        for env in std::mem::take(&mut self.polling.bg_pending) {
            if is_delay_command(&env.command) {
                dropped_queued += 1;
                let op_seq = env.op_seq.unwrap_or(0);
                send_envelope_completion(
                    env,
                    op_seq,
                    Err(AppError::new(
                        AppErrorKind::DelayTestFailed,
                        "延迟测试已取消",
                    )),
                );
            } else {
                kept.push_back(env);
            }
        }
        self.polling.bg_pending = kept;
        self.snapshot.busy.testing_nodes.clear();
        self.snapshot.busy.testing_groups.clear();
        self.snapshot.busy.delay_probe = None;
        // Drain stale queued progress updates from cancelled tasks.
        while self.polling.delay_progress_rx.try_recv().is_ok() {}
        self.publish();
        (cancelled_active, dropped_queued)
    }

    pub(crate) fn cancel_stale_delay_tasks(&mut self, current_gen: Option<&str>) -> bool {
        let active_stale = self.polling.bg_slots[DELAY_BG_SLOT]
            .as_ref()
            .is_some_and(|task| {
                task.core_generation
                    .as_deref()
                    .is_some_and(|g| Some(g) != current_gen)
                    || current_gen.is_none()
            });
        if !active_stale {
            return false;
        }
        let (cancelled_active, dropped_queued) = self.cancel_delay_tests_inner();
        cancelled_active || dropped_queued > 0
    }
}
