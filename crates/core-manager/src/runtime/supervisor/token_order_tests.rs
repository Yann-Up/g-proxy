use super::*;

#[test]
fn user_enqueued_before_auto_restart_keeps_user_token_alive() {
    let tokens = LifecycleTokens::default();
    let user = tokens.next_user_token();
    let auto = tokens.register_auto_restart();
    assert!(
        !user.is_cancelled(),
        "register_auto_restart must never cancel an already-issued user token"
    );
    assert!(!auto.is_cancelled());
    tokens.cancel_inflight();
    assert!(user.is_cancelled());
    assert!(auto.is_cancelled());
}

#[test]
fn auto_restart_before_user_command_gets_cancelled_but_not_new_user_token() {
    let tokens = LifecycleTokens::default();
    let auto = tokens.register_auto_restart();
    let user = tokens.next_user_token();
    assert!(
        auto.is_cancelled(),
        "new user command supersedes auto-restart"
    );
    assert!(
        !user.is_cancelled(),
        "fresh user token must start uncancelled"
    );
    tokens.cancel_inflight();
    assert!(user.is_cancelled());
}
