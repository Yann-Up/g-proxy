; gpui-proxy ordinary-user (P2) NSIS installer
; Per-user only: RequestExecutionLevel user, %LOCALAPPDATA%\Programs\gpui-proxy, HKCU registry.
; Core + Geo resources are synced into $INSTDIR\core by packaging/sync-core.ps1
; with SHA-256 verification, atomic ReplaceFile/MoveFile commits and interrupted-run recovery.
; P2 bundles the native cargo gpui-proxy-service-setup.exe plus gpui-proxy-service.exe payload and
; service-manifest.json beside gpui-proxy.exe (never registers a service from user-writable paths).
; Normal UI install/upgrade detects the SCM service, refuses to overwrite services registered under
; user-writable paths, and never stops or overwrites ProgramFiles/ProgramData SYSTEM service files.
; Full uninstall first stops UI via gpui-proxy.exe --exit, then user cores, then coordinates elevated
; service removal (UAC opt-out-able, default on), cleans owned clash:// HKCU registration, and only
; then removes verified per-user UI files and registry keys.

!ifdef CONFIG_NSH
  !include "${CONFIG_NSH}"
!endif

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "WinMessages.nsh"

!ifndef APP_VERSION
  !error "APP_VERSION is required (pass /DAPP_VERSION=... or /DCONFIG_NSH=...)"
!endif
!ifndef MIHOMO_VERSION
  !define MIHOMO_VERSION "unknown"
!endif
!ifndef MIHOMO_SHA256
  !define MIHOMO_SHA256 ""
!endif
!ifndef APP_EXE_PATH
  !error "APP_EXE_PATH is required"
!endif
!ifndef CORE_DIR
  !error "CORE_DIR is required"
!endif
!ifndef CORE_MANIFEST_PATH
  !error "CORE_MANIFEST_PATH is required"
!endif
!ifndef SYNC_SCRIPT_PATH
  !error "SYNC_SCRIPT_PATH is required"
!endif
!ifndef PROCESS_SCRIPT_PATH
  !error "PROCESS_SCRIPT_PATH is required"
!endif
!ifndef SERVICE_SETUP_EXE_PATH
  !define SERVICE_SETUP_EXE_PATH ""
!endif
!ifndef SERVICE_BINARY_PATH
  !define SERVICE_BINARY_PATH ""
!endif
!ifndef SERVICE_MANIFEST_BUNDLE_PATH
  !define SERVICE_MANIFEST_BUNDLE_PATH ""
!endif
!ifndef SERVICE_UNINSTALL_SCRIPT_PATH
  !define SERVICE_UNINSTALL_SCRIPT_PATH ""
!endif
!ifndef OUT_FILE
  !error "OUT_FILE is required"
!endif

!ifndef APP_VI_VERSION
  !define APP_VI_VERSION "0.1.0.0"
!endif

Unicode true
Name "GProxy"
BrandingText "GProxy"
VIProductVersion "${APP_VI_VERSION}"
VIFileVersion "${APP_VI_VERSION}"
VIAddVersionKey "ProductName" "GProxy"
VIAddVersionKey "FileDescription" "GProxy"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License"
RequestExecutionLevel user
ManifestDPIAware true
SetCompressor /SOLID lzma

!ifdef ICON_PATH
  !define MUI_ICON "${ICON_PATH}"
  !define MUI_UNICON "${ICON_PATH}"
!endif

InstallDir "$LOCALAPPDATA\Programs\gpui-proxy"
InstallDirRegKey HKCU "Software\gpui-proxy" "InstallDir"

!define APP_KEY "Software\gpui-proxy"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\gpui-proxy"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define RUN_VALUE_NAME "gpui-proxy"
!define CLASH_KEY "Software\Classes\clash"
!define CLASH_SHELL_KEY "Software\Classes\clash\shell"
!define CLASH_OPEN_KEY "Software\Classes\clash\shell\open"
!define CLASH_COMMAND_KEY "Software\Classes\clash\shell\open\command"
!define CLASH_FRIENDLY_NAME "URL:clash subscription protocol"
!define POWERSHELL_FLAGS "-NoProfile -NonInteractive -ExecutionPolicy Bypass"

Var /GLOBAL OptAutoLaunch
Var /GLOBAL OptDesktop
Var /GLOBAL OptRegisterClash
Var /GLOBAL OptUpgradeService
Var /GLOBAL CbAutoLaunch
Var /GLOBAL CbDesktop
Var /GLOBAL CbRegisterClash
Var /GLOBAL CbUpgradeService
Var /GLOBAL AppHome
Var /GLOBAL AppCoreDir
Var /GLOBAL PowerShellExe
Var /GLOBAL OldInstDir
Var /GLOBAL AppExePath
Var /GLOBAL OldAppExePath
Var /GLOBAL ServiceSetupExePath
Var /GLOBAL InstDirArg
Var /GLOBAL OldInstDirArg
Var /GLOBAL AppCoreDirArg
Var /GLOBAL ServiceWasPresent
Var /GLOBAL UnRemoveAutoLaunch
Var /GLOBAL UnDeleteUserData
Var /GLOBAL UnCbRemoveRun
Var /GLOBAL UnCbDeleteData
Var /GLOBAL UnRemoveService
Var /GLOBAL UnCbRemoveService
Var /GLOBAL UnServiceInstaller

; Windows CommandLineToArgvW treats \" as an escaped quote. A directory at a drive root (D:\)
; ends in a backslash, so any backslash immediately before a closing quote must be doubled.
!macro CmdDirArg DirValue DestVar
  StrCpy ${DestVar} "${DirValue}"
  StrLen $R8 "${DestVar}"
  ${If} $R8 > 0
    StrCpy $R9 "${DestVar}" 1 -1
    ${If} $R9 == '\'
      StrCpy ${DestVar} "${DestVar}\"
    ${EndIf}
  ${EndIf}
!macroend

!macro BuildFileInDir DirValue FileName DestVar
  StrLen $R8 "${DirValue}"
  ${If} $R8 > 0
    StrCpy $R9 "${DirValue}" 1 -1
    ${If} $R9 == '\'
      StrCpy ${DestVar} "${DirValue}${FileName}"
    ${Else}
      StrCpy ${DestVar} "${DirValue}\${FileName}"
    ${EndIf}
  ${Else}
    StrCpy ${DestVar} ""
  ${EndIf}
!macroend

!macro CleanOwnedClashRegistration ExePath1 ExePath2
  StrCpy $R7 0
  ReadRegStr $0 HKCU "${CLASH_COMMAND_KEY}" ""
  ${If} "${ExePath1}" != ""
    ${If} $0 == '"${ExePath1}" "%1"'
      StrCpy $R7 1
    ${EndIf}
  ${EndIf}
  ${If} $R7 != 1
    ${If} "${ExePath2}" != ""
      ${If} $0 == '"${ExePath2}" "%1"'
        StrCpy $R7 1
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ${If} $R7 == 1
    DeleteRegValue HKCU "${CLASH_COMMAND_KEY}" ""
    DeleteRegValue HKCU "${CLASH_KEY}" "URL Protocol"
    DeleteRegValue HKCU "${CLASH_KEY}" ""
    DeleteRegKey /ifempty HKCU "${CLASH_COMMAND_KEY}"
    DeleteRegKey /ifempty HKCU "${CLASH_OPEN_KEY}"
    DeleteRegKey /ifempty HKCU "${CLASH_SHELL_KEY}"
    DeleteRegKey /ifempty HKCU "${CLASH_KEY}"
  ${EndIf}
!macroend

!macro RefreshInstDirPaths
  StrCpy $AppHome "$INSTDIR"
  StrCpy $AppCoreDir "$INSTDIR\core"
  !insertmacro BuildFileInDir "$INSTDIR" "gpui-proxy.exe" $AppExePath
  !insertmacro BuildFileInDir "$INSTDIR" "gpui-proxy-service-setup.exe" $ServiceSetupExePath
!macroend

!macro CleanUserDataSubdir Name
  System::Call 'kernel32::GetFileAttributesW(t "$AppHome\${Name}") i .r0'
  ${If} $0 != -1
    IntOp $1 $0 & 1024
    ${If} $1 == 0
      RMDir /r "$AppHome\${Name}"
    ${Else}
      DetailPrint "Skipped reparse-point user data subdir: $AppHome\${Name}"
    ${EndIf}
  ${EndIf}
!macroend

!macro InitCommonVars
  SetShellVarContext current
  !insertmacro RefreshInstDirPaths
  IfFileExists "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" 0 +3
    StrCpy $PowerShellExe "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    Goto +2
    StrCpy $PowerShellExe "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
!macroend

!define MUI_FINISHPAGE_RUN "$INSTDIR\gpui-proxy.exe"
!define MUI_FINISHPAGE_RUN_TEXT "$(FinishRunText)"

!ifdef UNINST_SIGN_ENABLED
  !if "${UNINST_SIGN_TIMESTAMP}" != ""
    !uninstfinalize '"${UNINST_SIGN_TOOL}" sign /fd sha256 /sha1 "${UNINST_SIGN_THUMBPRINT}" /tr "${UNINST_SIGN_TIMESTAMP}" /td sha256 "%1"'
  !else
    !uninstfinalize '"${UNINST_SIGN_TOOL}" sign /fd sha256 /sha1 "${UNINST_SIGN_THUMBPRINT}" "%1"'
  !endif
!endif

!macro ParseFlagSwitch SwitchName DestVar CheckedValue
  ${GetOptions} $CMDLINE "${SwitchName}" $R0
  ${IfNot} ${Errors}
    StrCpy ${DestVar} "${CheckedValue}"
  ${EndIf}
  ClearErrors
!macroend

!insertmacro MUI_PAGE_DIRECTORY
Page custom PageOptions PageOptionsLeave
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
UninstPage custom un.OptionsPage un.OptionsPageLeave
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "SimpChinese"

LangString OptionsHeader ${LANG_ENGLISH} "GProxy options"
LangString OptionsHeader ${LANG_SIMPCHINESE} "GProxy 安装选项"
LangString OptionsSubheader ${LANG_ENGLISH} "Choose protocol, service and shortcut options. Bundled core files are verified and synced automatically."
LangString OptionsSubheader ${LANG_SIMPCHINESE} "选择协议、服务与快捷方式选项。内置内核与 Geo 文件会自动校验并同步。"
LangString OptAutoLaunchLabel ${LANG_ENGLISH} "Launch GProxy automatically when I sign in to Windows"
LangString OptAutoLaunchLabel ${LANG_SIMPCHINESE} "登录 Windows 时自动启动 GProxy"
LangString OptDesktopLabel ${LANG_ENGLISH} "Create a desktop shortcut"
LangString OptDesktopLabel ${LANG_SIMPCHINESE} "创建桌面快捷方式"
LangString OptClashLabel ${LANG_ENGLISH} "Register clash:// URL protocol handler for this user (optional)"
LangString OptClashLabel ${LANG_SIMPCHINESE} "为当前用户注册 clash:// 协议处理程序（可选）"
LangString OptServiceLabel ${LANG_ENGLISH} "Also install or upgrade the privileged TUN service after setup (needs UAC approval)"
LangString OptServiceLabel ${LANG_SIMPCHINESE} "安装后同时安装或升级特权 TUN 服务（需要 UAC 管理员授权）"
LangString OptCoreInfo ${LANG_ENGLISH} "Bundled mihomo and Geo resources are synced under the install directory:$\r$\n$AppCoreDir$\r$\nNormal UI setup updates only files under this per-user install directory; an installed SYSTEM service is detected and left untouched unless you opt into service setup above."
LangString OptCoreInfo ${LANG_SIMPCHINESE} "内置 mihomo 与 Geo 资源同步位置（跟随安装目录）：$\r$\n$AppCoreDir$\r$\n常规界面安装仅更新该用户安装目录下的文件；已安装的 SYSTEM 服务会被检测并保持不变，除非您在上方勾选服务安装。"
LangString UnHeader ${LANG_ENGLISH} "Uninstall GProxy options"
LangString UnHeader ${LANG_SIMPCHINESE} "卸载 GProxy 选项"
LangString UnSubheader ${LANG_ENGLISH} "Choose service removal and whether to delete personal user data."
LangString UnSubheader ${LANG_SIMPCHINESE} "选择是否移除特权服务以及是否删除个人用户数据。"
LangString UnOptRunLabel ${LANG_ENGLISH} "Remove auto-launch entry for this installation"
LangString UnOptRunLabel ${LANG_SIMPCHINESE} "移除本安装的开机自启项"
LangString UnOptDataLabel ${LANG_ENGLISH} "Delete user config, subscriptions and logs (keep program files)"
LangString UnOptDataLabel ${LANG_SIMPCHINESE} "删除用户配置、订阅与日志（保留程序文件）"
LangString UnOptSvcLabel ${LANG_ENGLISH} "Also remove privileged TUN service (needs administrator approval)"
LangString UnOptSvcLabel ${LANG_SIMPCHINESE} "同时移除特权 TUN 服务（需要管理员授权）"
LangString UnInfoLabel ${LANG_ENGLISH} "User data is stored inside the install directory: $AppHome$\r$\nPreserved by default; deleting data removes only config/subscription/log items. Service uninstall needs UAC."
LangString UnInfoLabel ${LANG_SIMPCHINESE} "用户数据目录（即安装目录）：$AppHome$\r$\n默认保留；勾选删除仅清理配置/订阅/日志项，不动程序文件。卸载服务需 UAC。"
LangString FinishRunText ${LANG_ENGLISH} "Launch GProxy now"
LangString FinishRunText ${LANG_SIMPCHINESE} "立即启动 GProxy"

OutFile "${OUT_FILE}"

Function .onInit
  !insertmacro InitCommonVars
  StrCpy $OptDesktop ${BST_CHECKED}
  StrCpy $OptAutoLaunch ${BST_UNCHECKED}
  StrCpy $OptRegisterClash ${BST_UNCHECKED}
  StrCpy $OptUpgradeService ${BST_UNCHECKED}
  StrCpy $OldInstDir ""
  ReadRegStr $OldInstDir HKCU "${APP_KEY}" "InstallDir"
  StrCpy $OldAppExePath ""
  ${If} $OldInstDir != ""
    !insertmacro BuildFileInDir "$OldInstDir" "gpui-proxy.exe" $OldAppExePath
  ${EndIf}
  ReadRegStr $0 HKCU "${CLASH_COMMAND_KEY}" ""
  ${If} $AppExePath != ""
    ${If} $0 == '"$AppExePath" "%1"'
      StrCpy $OptRegisterClash ${BST_CHECKED}
    ${EndIf}
  ${EndIf}
  ${If} $OptRegisterClash != ${BST_CHECKED}
    ${If} $OldAppExePath != ""
      ${If} $0 == '"$OldAppExePath" "%1"'
        StrCpy $OptRegisterClash ${BST_CHECKED}
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
  ${If} $0 != ""
    StrCpy $OptAutoLaunch ${BST_CHECKED}
  ${EndIf}
  !insertmacro ParseFlagSwitch "/AUTOLAUNCH" $OptAutoLaunch ${BST_CHECKED}
  !insertmacro ParseFlagSwitch "/REGISTER_CLASH" $OptRegisterClash ${BST_CHECKED}
FunctionEnd

Function PageOptions
  !insertmacro RefreshInstDirPaths
  nsDialogs::Create 1018
  Pop $R0
  ${If} $R0 == error
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "$(OptionsHeader)" "$(OptionsSubheader)"
  ${NSD_CreateCheckbox} 0 0 100% 12u "$(OptAutoLaunchLabel)"
  Pop $CbAutoLaunch
  ${NSD_SetState} $CbAutoLaunch $OptAutoLaunch
  ${NSD_CreateCheckbox} 0 16u 100% 12u "$(OptDesktopLabel)"
  Pop $CbDesktop
  ${NSD_SetState} $CbDesktop $OptDesktop
  ${NSD_CreateCheckbox} 0 32u 100% 12u "$(OptClashLabel)"
  Pop $CbRegisterClash
  ${NSD_SetState} $CbRegisterClash $OptRegisterClash
  ${NSD_CreateCheckbox} 0 48u 100% 12u "$(OptServiceLabel)"
  Pop $CbUpgradeService
  ${NSD_SetState} $CbUpgradeService $OptUpgradeService
  ${NSD_CreateLabel} 0 66u 100% 44u "$(OptCoreInfo)"
  Pop $R1
  nsDialogs::Show
FunctionEnd

Function PageOptionsLeave
  ${NSD_GetState} $CbAutoLaunch $OptAutoLaunch
  ${NSD_GetState} $CbDesktop $OptDesktop
  ${NSD_GetState} $CbRegisterClash $OptRegisterClash
  ${NSD_GetState} $CbUpgradeService $OptUpgradeService
FunctionEnd

Section "-Prepare" SecPrepare
  SetShellVarContext current
  SetOutPath "$PLUGINSDIR"
  File /oname=process-control.ps1 "${PROCESS_SCRIPT_PATH}"
  File /oname=sync-core.ps1 "${SYNC_SCRIPT_PATH}"
  !if "${SERVICE_UNINSTALL_SCRIPT_PATH}" != ""
  File /oname=service-uninstall.ps1 "${SERVICE_UNINSTALL_SCRIPT_PATH}"
  !endif
  SetOutPath "$PLUGINSDIR\exit-helper"
  File /oname=gpui-proxy.exe "${APP_EXE_PATH}"

  !insertmacro RefreshInstDirPaths
  !insertmacro CmdDirArg "$INSTDIR" $InstDirArg
  !insertmacro CmdDirArg "$OldInstDir" $OldInstDirArg
  !insertmacro CmdDirArg "$AppCoreDir" $AppCoreDirArg
  StrCpy $R4 ""
  ${If} $OldInstDir != ""
    ${If} $OldInstDir != $INSTDIR
      StrCpy $R4 ' -PreviousInstallDir "$OldInstDirArg"'
    ${EndIf}
  ${EndIf}

  stop_ui_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\process-control.ps1" -Action StopUi -InstallDir "$InstDirArg" -CoreDir "$AppCoreDirArg"$R4 -ExitExePath "$PLUGINSDIR\exit-helper\gpui-proxy.exe" -GracefulTimeoutSec 15'
  nsExec::ExecToLog $R1
  Pop $0
  ${If} $0 != 0
    ${If} ${Silent}
      Abort "gpui-proxy is still running (exit code $0). Close it before installing or upgrading."
    ${Else}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "gpui-proxy is still running from $INSTDIR (or a previous install directory).$\r$\nClose it (including from the system tray) so it can stop its core and restore system proxy settings, then click Retry.$\r$\nClick Cancel to abort installation." /SD IDCANCEL IDRETRY stop_ui_retry
      Abort "Installation cancelled because gpui-proxy is still running."
    ${EndIf}
  ${EndIf}

  stop_core_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\process-control.ps1" -Action StopCore -InstallDir "$InstDirArg" -CoreDir "$AppCoreDirArg"$R4'
  nsExec::ExecToLog $R1
  Pop $0
  ${If} $0 != 0
    ${If} ${Silent}
      Abort "Core process termination could not be confirmed (exit code $0). Close any running mihomo processes for this core directory, then run the installer again."
    ${Else}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Core process termination could not be confirmed (exit code $0).$\r$\nA mihomo process may still be running and holding core files.$\r$\nClick Retry to try stopping it again, or Cancel to abort installation without modifying installed files or settings." /SD IDCANCEL IDRETRY stop_core_retry
      Abort "Installation cancelled because core process termination could not be confirmed."
    ${EndIf}
  ${EndIf}

  StrCpy $ServiceWasPresent 0
  !if "${SERVICE_UNINSTALL_SCRIPT_PATH}" != ""
  service_query_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\service-uninstall.ps1" -Action QueryService -InstallDir "$InstDirArg" -CoreDir "$AppCoreDirArg"'
  nsExec::ExecToLog $R1
  Pop $0
  ${If} $0 == 0
    StrCpy $ServiceWasPresent 1
    DetailPrint "Privileged TUN service is registered in SCM; UI setup leaves SYSTEM service files and running state untouched."
  ${ElseIf} $0 == 3
    DetailPrint "No privileged TUN service is registered in SCM."
  ${ElseIf} $0 == 4
    ${If} ${Silent}
      Abort "Privileged service is registered with a binary path inside the user install/core directory; refusing to overwrite it."
    ${EndIf}
    MessageBox MB_ICONSTOP|MB_OK "The privileged SYSTEM service is registered with a binary path inside a user-writable install/core directory.$\r$\nRefusing to overwrite a running SYSTEM binary in a user directory. Remove or repair the privileged service first, then re-run this installer." /SD IDOK
    Abort "Privileged service has an unsafe user-writable binary path."
  ${Else}
    ${If} ${Silent}
      Abort "Could not query privileged TUN service state (exit code $0). Refusing to install without knowing SYSTEM service state."
    ${Else}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Could not query privileged TUN service state (exit code $0).$\r$\nClick Retry to check again or Cancel to abort installation before any file changes." /SD IDCANCEL IDRETRY service_query_retry
      Abort "Service state query failed during installation."
    ${EndIf}
  ${EndIf}
  !endif

  SetOutPath "$INSTDIR"
  File "${APP_EXE_PATH}"
  !if "${SERVICE_SETUP_EXE_PATH}" != ""
  File /oname=gpui-proxy-service-setup.exe "${SERVICE_SETUP_EXE_PATH}"
  !endif
  !if "${SERVICE_BINARY_PATH}" != ""
  File /oname=gpui-proxy-service.exe "${SERVICE_BINARY_PATH}"
  !endif
  !if "${SERVICE_MANIFEST_BUNDLE_PATH}" != ""
  File /oname=service-manifest.json "${SERVICE_MANIFEST_BUNDLE_PATH}"
  !endif

  SetOutPath "$INSTDIR\resources\scripts"
  File /oname=sync-core.ps1 "${SYNC_SCRIPT_PATH}"
  File /oname=process-control.ps1 "${PROCESS_SCRIPT_PATH}"

  SetOutPath "$INSTDIR\resources"
  File /oname=core-manifest.json "${CORE_MANIFEST_PATH}"

  SetOutPath "$INSTDIR\resources\core"
  File "${CORE_DIR}\mihomo.exe"
  File "${CORE_DIR}\geoip.metadb"
  File "${CORE_DIR}\geosite.dat"
  File "${CORE_DIR}\country.mmdb"

  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\sync-core.ps1" -SourceDir "$INSTDIR\resources\core" -TargetDir "$AppCoreDir" -ManifestPath "$INSTDIR\resources\core-manifest.json"'
  nsExec::ExecToLog $R1
  Pop $0
  ${If} $0 != 0
    ${If} ${Silent}
      Abort "Core resource synchronization failed with exit code $0. Re-run the installer to recover and complete sync."
    ${Else}
      MessageBox MB_ICONSTOP|MB_OK "Core resource synchronization failed with exit code $0.$\r$\nAny partially staged files will be recovered by running this installer again. See the log above for details."
    ${EndIf}
    Abort "Core resource synchronization failed with exit code $0."
  ${EndIf}

  SetOutPath "$INSTDIR"
  CreateDirectory "$SMPROGRAMS"
  CreateShortcut "$SMPROGRAMS\GProxy.lnk" "$INSTDIR\gpui-proxy.exe" "" "$INSTDIR\gpui-proxy.exe" 0
  Delete "$SMPROGRAMS\gpui-proxy.lnk"

  ${If} $OptDesktop == ${BST_CHECKED}
    CreateShortcut "$DESKTOP\GProxy.lnk" "$INSTDIR\gpui-proxy.exe" "" "$INSTDIR\gpui-proxy.exe" 0
    Delete "$DESKTOP\gpui-proxy.lnk"
  ${Else}
    Delete "$DESKTOP\GProxy.lnk"
    Delete "$DESKTOP\gpui-proxy.lnk"
  ${EndIf}

  ${If} $OptAutoLaunch == ${BST_CHECKED}
    WriteRegStr HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}" '"$AppExePath"'
  ${Else}
    ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${If} $0 == '"$AppExePath"'
      DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${ElseIf} $0 == '"$INSTDIR\gpui-proxy.exe"'
      DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${EndIf}
  ${EndIf}

  ${If} $OptRegisterClash == ${BST_CHECKED}
    WriteRegStr HKCU "${CLASH_KEY}" "" "${CLASH_FRIENDLY_NAME}"
    WriteRegStr HKCU "${CLASH_KEY}" "URL Protocol" ""
    WriteRegStr HKCU "${CLASH_COMMAND_KEY}" "" '"$AppExePath" "%1"'
  ${Else}
    StrCpy $OldAppExePath ""
    ${If} $OldInstDir != ""
      !insertmacro BuildFileInDir "$OldInstDir" "gpui-proxy.exe" $OldAppExePath
    ${EndIf}
    !insertmacro CleanOwnedClashRegistration "$AppExePath" "$OldAppExePath"
  ${EndIf}
  DeleteRegValue HKCU "${APP_KEY}" "ClashProtocolRegistered"

  WriteRegStr HKCU "${APP_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${APP_KEY}" "MihomoVersion" "${MIHOMO_VERSION}"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "GProxy"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "MihomoVersion" "${MIHOMO_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "MihomoSha256" "${MIHOMO_SHA256}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "GProxy"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$AppExePath"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1

  ${If} $OptUpgradeService == ${BST_CHECKED}
    ${If} $ServiceWasPresent == 1
      StrCpy $R2 "upgrade"
    ${Else}
      StrCpy $R2 "install"
    ${EndIf}
    StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\service-uninstall.ps1" -Action InvokeServiceSetup -ServiceVerb $R2 -InstallerPath "$ServiceSetupExePath"'
    nsExec::ExecToLog $R1
    Pop $0
    ${If} $0 == 0
      DetailPrint "Opt-in privileged TUN service setup completed and service presence verified."
    ${ElseIf} $0 == 1223
      DetailPrint "UAC cancelled for opt-in service setup: UI setup completed; privileged service was NOT installed/upgraded."
      ${If} ${Silent}
        SetErrorLevel 1223
      ${Else}
        MessageBox MB_OK|MB_ICONEXCLAMATION "UI setup completed, but administrator approval for the privileged TUN service was cancelled. The service was NOT installed/upgraded. You can retry it from the app's service settings." /SD IDOK
      ${EndIf}
    ${Else}
      DetailPrint "Opt-in service setup did not complete (exit code $0): UI setup completed; service state is not verified complete."
      ${If} ${Silent}
        SetErrorLevel $0
      ${Else}
        MessageBox MB_OK|MB_ICONEXCLAMATION "UI setup completed, but privileged TUN service setup returned exit code $0. The service may NOT be installed or upgraded; use the in-app service repair/upgrade action to finish." /SD IDOK
      ${EndIf}
    ${EndIf}
  ${EndIf}
SectionEnd

Function .onInstFailed
  DetailPrint "Installation did not complete. Partially extracted UI files in $INSTDIR can be overwritten by running the installer again."
FunctionEnd

Function un.onInit
  !insertmacro InitCommonVars
  StrCpy $OldInstDir ""
  ReadRegStr $OldInstDir HKCU "${APP_KEY}" "InstallDir"
  ${If} $OldInstDir != ""
    StrCpy $AppCoreDir "$OldInstDir\core"
  ${EndIf}
  StrCpy $UnRemoveAutoLaunch ${BST_CHECKED}
  StrCpy $UnDeleteUserData ${BST_UNCHECKED}
  StrCpy $UnRemoveService ${BST_CHECKED}
  ${If} ${Silent}
    StrCpy $UnRemoveService ${BST_UNCHECKED}
  ${EndIf}
  !insertmacro ParseFlagSwitch "/KEEP_SERVICE" $UnRemoveService ${BST_UNCHECKED}
  !insertmacro ParseFlagSwitch "/DELETE_DATA" $UnDeleteUserData ${BST_CHECKED}
FunctionEnd

Function un.OptionsPage
  nsDialogs::Create 1018
  Pop $R0
  ${If} $R0 == error
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "$(UnHeader)" "$(UnSubheader)"
  ${NSD_CreateCheckbox} 0 0 100% 12u "$(UnOptRunLabel)"
  Pop $UnCbRemoveRun
  ${NSD_SetState} $UnCbRemoveRun $UnRemoveAutoLaunch
  ${NSD_CreateCheckbox} 0 16u 100% 12u "$(UnOptDataLabel)"
  Pop $UnCbDeleteData
  ${NSD_SetState} $UnCbDeleteData $UnDeleteUserData
  ${NSD_CreateCheckbox} 0 32u 100% 12u "$(UnOptSvcLabel)"
  Pop $UnCbRemoveService
  ${NSD_SetState} $UnCbRemoveService $UnRemoveService
  ${NSD_CreateLabel} 0 50u 100% 32u "$(UnInfoLabel)"
  Pop $R1
  nsDialogs::Show
FunctionEnd

Function un.OptionsPageLeave
  ${NSD_GetState} $UnCbRemoveRun $UnRemoveAutoLaunch
  ${NSD_GetState} $UnCbDeleteData $UnDeleteUserData
  ${NSD_GetState} $UnCbRemoveService $UnRemoveService
FunctionEnd

Section "Uninstall"
  SetShellVarContext current
  SetOutPath "$PLUGINSDIR"
  File /oname=process-control.ps1 "${PROCESS_SCRIPT_PATH}"

  !insertmacro CmdDirArg "$INSTDIR" $InstDirArg
  !insertmacro CmdDirArg "$OldInstDir" $OldInstDirArg
  !insertmacro CmdDirArg "$AppCoreDir" $AppCoreDirArg
  StrCpy $R4 ""
  ${If} $OldInstDir != ""
    ${If} $OldInstDir != $INSTDIR
      StrCpy $R4 ' -PreviousInstallDir "$OldInstDirArg"'
    ${EndIf}
  ${EndIf}
  un_stop_ui_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\process-control.ps1" -Action StopUi -InstallDir "$InstDirArg" -CoreDir "$AppCoreDirArg"$R4 -GracefulTimeoutSec 15'
  nsExec::ExecToLog $R1
  Pop $0
  ${If} $0 != 0
    ${If} ${Silent}
      Abort "gpui-proxy is still running (exit code $0). Close it from the tray so system proxy is restored, then run uninstall again."
    ${Else}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "gpui-proxy is still running from $INSTDIR (or a previous install directory).$\r$\nClose it from the system tray so it can restore system proxy settings, then click Retry.$\r$\nClick Cancel to leave gpui-proxy installed." /SD IDCANCEL IDRETRY un_stop_ui_retry
      Abort "Uninstall cancelled because gpui-proxy is still running."
    ${EndIf}
  ${EndIf}

  un_stop_core_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\process-control.ps1" -Action StopCore -InstallDir "$InstDirArg" -CoreDir "$AppCoreDirArg"$R4'
  nsExec::ExecToLog $R1
  Pop $0
  ${If} $0 != 0
    ${If} ${Silent}
      Abort "Core process termination could not be confirmed (exit code $0). Close any running mihomo processes for this core directory, then run uninstall again."
    ${Else}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Core process termination could not be confirmed (exit code $0).$\r$\nA mihomo process may still be running and holding core files or user data.$\r$\nClick Retry to try stopping it again, or Cancel to leave gpui-proxy installed and all user data unchanged." /SD IDCANCEL IDRETRY un_stop_core_retry
      Abort "Uninstall cancelled because core process termination could not be confirmed."
    ${EndIf}
  ${EndIf}

  !if "${SERVICE_UNINSTALL_SCRIPT_PATH}" != ""
  File /oname=service-uninstall.ps1 "${SERVICE_UNINSTALL_SCRIPT_PATH}"
  !if "${SERVICE_SETUP_EXE_PATH}" != ""
  SetOutPath "$PLUGINSDIR"
  File /oname=gpui-proxy-service-setup.exe "${SERVICE_SETUP_EXE_PATH}"
  !endif
  StrCpy $UnServiceInstaller "$PLUGINSDIR\gpui-proxy-service-setup.exe"
  IfFileExists "$UnServiceInstaller" un_svc_path_ready 0
    StrCpy $UnServiceInstaller "$INSTDIR\gpui-proxy-service-setup.exe"
  un_svc_path_ready:

  un_svc_query_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\service-uninstall.ps1" -Action QueryService'
  nsExec::ExecToLog $R1
  Pop $0
  ${If} $0 == 0
    ${If} $UnRemoveService == ${BST_CHECKED}
      un_svc_uninstall_retry:
      StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\service-uninstall.ps1" -Action InvokeUninstall -InstallerPath "$UnServiceInstaller"'
      nsExec::ExecToLog $R1
      Pop $0
      ${If} $0 == 1223
        DetailPrint "UAC elevation cancelled: privileged TUN service remains installed. NOT a complete uninstall."
        ${If} ${Silent}
          SetErrorLevel 1223
          Abort "UAC elevation cancelled; privileged TUN service still installed. Complete uninstall not performed."
        ${Else}
          MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "UAC elevation was cancelled. The privileged TUN service is still installed.$\r$\nThis is NOT a complete uninstall: gpui-proxy UI files and settings have been left installed.$\r$\nClick Retry to run the elevated service uninstaller again, or Cancel to leave gpui-proxy installed." /SD IDCANCEL IDRETRY un_svc_uninstall_retry
          SetErrorLevel 1223
          Abort "Uninstall cancelled after UAC cancellation; privileged TUN service remains installed."
        ${EndIf}
      ${ElseIf} $0 != 0
        DetailPrint "Service removal incomplete (exit code $0); service or protected binaries remain installed. NOT a complete uninstall."
        ${If} ${Silent}
          SetErrorLevel 20
          Abort "Privileged service removal failed or is pending; service remains installed and complete uninstall is not reported."
        ${Else}
          MessageBox MB_RETRYCANCEL|MB_ICONSTOP "Privileged service removal did not complete (exit code $0).$\r$\nThe service or protected binaries may still be installed. This is NOT a complete uninstall.$\r$\nClick Retry to try again, or Cancel to stop uninstall with UI files left in place and report failure." /SD IDCANCEL IDRETRY un_svc_uninstall_retry
          SetErrorLevel 20
          Abort "Privileged service removal incomplete; refusing to claim a complete uninstall."
        ${EndIf}
      ${EndIf}
    ${Else}
      DetailPrint "Privileged TUN service kept by user choice: UI-only removal follows and service remains installed."
    ${EndIf}
  ${ElseIf} $0 == 3
    DetailPrint "No privileged TUN service is registered in SCM."
  ${Else}
    DetailPrint "Service registration query failed (exit code $0); refusing to assume service state during uninstall."
    ${If} ${Silent}
      SetErrorLevel 22
      Abort "Could not query privileged service state during uninstall; left gpui-proxy installed and reported failure."
    ${Else}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "Could not query the privileged TUN service state (exit code $0).$\r$\nClick Retry to check again or Cancel to abort uninstall without claiming success." /SD IDCANCEL IDRETRY un_svc_query_retry
      SetErrorLevel 22
      Abort "Service state query failed during uninstall."
    ${EndIf}
  ${EndIf}
  !endif

  ${If} $UnRemoveAutoLaunch == ${BST_CHECKED}
    ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${If} $0 == '"$AppExePath"'
      DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${ElseIf} $0 == '"$INSTDIR\gpui-proxy.exe"'
      DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${EndIf}
  ${EndIf}

  StrCpy $OldAppExePath ""
  ${If} $OldInstDir != ""
    !insertmacro BuildFileInDir "$OldInstDir" "gpui-proxy.exe" $OldAppExePath
  ${EndIf}
  !insertmacro CleanOwnedClashRegistration "$AppExePath" "$OldAppExePath"

  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  DeleteRegKey HKCU "${APP_KEY}"

  Delete "$SMPROGRAMS\GProxy.lnk"
  Delete "$SMPROGRAMS\gpui-proxy.lnk"
  Delete "$DESKTOP\GProxy.lnk"
  Delete "$DESKTOP\gpui-proxy.lnk"

  Delete "$INSTDIR\gpui-proxy.exe"
  Delete "$INSTDIR\gpui-proxy-service-setup.exe"
  Delete "$INSTDIR\gpui-proxy-service.exe"
  Delete "$INSTDIR\service-manifest.json"
  Delete "$INSTDIR\resources\core\mihomo.exe"
  Delete "$INSTDIR\resources\core\geoip.metadb"
  Delete "$INSTDIR\resources\core\geosite.dat"
  Delete "$INSTDIR\resources\core\country.mmdb"
  Delete "$INSTDIR\resources\core-manifest.json"
  Delete "$INSTDIR\resources\scripts\sync-core.ps1"
  Delete "$INSTDIR\resources\scripts\process-control.ps1"
  Delete "$INSTDIR\Uninstall.exe"

  RMDir "$INSTDIR\resources\core"
  RMDir "$INSTDIR\resources\scripts"
  RMDir "$INSTDIR\resources"

  ${If} $AppCoreDir != ""
    Delete "$AppCoreDir\mihomo.exe"
    Delete "$AppCoreDir\geoip.metadb"
    Delete "$AppCoreDir\geosite.dat"
    Delete "$AppCoreDir\country.mmdb"
    Delete "$AppCoreDir\core-manifest.json"
    Delete "$AppCoreDir\core-sync-intent.json"
    Delete "$AppCoreDir\geo-provenance.json"
    Delete "$AppCoreDir\cache.db"
    RMDir "$AppCoreDir"
  ${EndIf}

  RMDir "$INSTDIR"

  ${If} $UnDeleteUserData == ${BST_CHECKED}
    ${If} $AppHome != ""
      Push $0
      Push $1
      System::Call 'kernel32::GetFileAttributesW(t "$AppHome") i .r0'
      ${If} $0 == -1
        DetailPrint "User data path does not exist; nothing to remove: $AppHome"
      ${Else}
        IntOp $1 $0 & 1024
        ${If} $1 != 0
          DetailPrint "Refused to delete user data: $AppHome is a reparse point or NTFS junction"
        ${Else}
          Delete "$AppHome\settings.json"
          Delete "$AppHome\settings.json.bak"
          Delete "$AppHome\profiles.json"
          Delete "$AppHome\profiles.json.bak"
          Delete "$AppHome\ui-state.json"
          Delete "$AppHome\ui-state.json.bak"
          Delete "$AppHome\global-merge.yaml"
          Delete "$AppHome\global-merge.yaml.bak"
          !insertmacro CleanUserDataSubdir "profiles"
          !insertmacro CleanUserDataSubdir "runtime"
          !insertmacro CleanUserDataSubdir "logs"
          !insertmacro CleanUserDataSubdir "staging"
          !insertmacro CleanUserDataSubdir "geo-update-staging"
          !insertmacro CleanUserDataSubdir "data"
          DetailPrint "Removed owned user data items under $AppHome; program files left untouched."
        ${EndIf}
      ${EndIf}
      Pop $1
      Pop $0
    ${Else}
      DetailPrint "Skipped empty AppHome path"
    ${EndIf}
  ${Else}
    DetailPrint "Preserved user data in install directory: $AppHome"
  ${EndIf}
SectionEnd
