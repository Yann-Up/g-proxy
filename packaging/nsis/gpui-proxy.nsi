; gpui-proxy ordinary-user (P2) NSIS installer
; Per-user only: RequestExecutionLevel user, %LOCALAPPDATA%\Programs\gpui-proxy, HKCU registry.
; Core + Geo resources are synced into %APPDATA%\gpui-proxy\core by packaging/sync-core.ps1
; with SHA-256 verification, atomic ReplaceFile/MoveFile commits and interrupted-run recovery.
; P3 privileged service and TUN components are intentionally not installed, stopped or removed here.

!ifdef CONFIG_NSH
  !include "${CONFIG_NSH}"
!endif

!include "MUI2.nsh"
!include "LogicLib.nsh"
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
!ifndef OUT_FILE
  !error "OUT_FILE is required"
!endif

!ifndef APP_VI_VERSION
  !define APP_VI_VERSION "0.1.0.0"
!endif

Unicode true
Name "gpui-proxy"
BrandingText "gpui-proxy"
VIProductVersion "${APP_VI_VERSION}"
VIFileVersion "${APP_VI_VERSION}"
VIAddVersionKey "ProductName" "gpui-proxy"
VIAddVersionKey "FileDescription" "gpui-proxy"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" ""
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
!define POWERSHELL_FLAGS "-NoProfile -NonInteractive -ExecutionPolicy Bypass"

Var /GLOBAL OptAutoLaunch
Var /GLOBAL OptDesktop
Var /GLOBAL CbAutoLaunch
Var /GLOBAL CbDesktop
Var /GLOBAL AppHome
Var /GLOBAL AppCoreDir
Var /GLOBAL PowerShellExe
Var /GLOBAL UnRemoveAutoLaunch
Var /GLOBAL UnDeleteUserData
Var /GLOBAL UnCbRemoveRun
Var /GLOBAL UnCbDeleteData

!macro InitCommonVars
  SetShellVarContext current
  StrCpy $AppHome "$APPDATA\gpui-proxy"
  StrCpy $AppCoreDir "$AppHome\core"
  IfFileExists "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" 0 +3
    StrCpy $PowerShellExe "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    Goto +2
    StrCpy $PowerShellExe "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"
!macroend

!define MUI_FINISHPAGE_RUN "$INSTDIR\gpui-proxy.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch gpui-proxy now"

Page custom PageOptions PageOptionsLeave
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
UninstPage custom un.OptionsPage un.OptionsPageLeave
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"
OutFile "${OUT_FILE}"

Function .onInit
  !insertmacro InitCommonVars
  StrCpy $OptDesktop ${BST_CHECKED}
  StrCpy $OptAutoLaunch ${BST_UNCHECKED}
  ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
  ${If} $0 != ""
    StrCpy $OptAutoLaunch ${BST_CHECKED}
  ${EndIf}
FunctionEnd

Function PageOptions
  nsDialogs::Create 1018
  Pop $R0
  ${If} $R0 == error
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "gpui-proxy options" "Choose auto-launch and shortcut options. Bundled core files are verified and synced automatically."
  ${NSD_CreateLabel} 0 0 100% 28u "Bundled mihomo and Geo resources are SHA-256 verified and synced to:$\r$\n$AppCoreDir"
  Pop $R1
  ${NSD_CreateCheckbox} 0 34u 100% 12u "Launch gpui-proxy automatically when I sign in to Windows"
  Pop $CbAutoLaunch
  ${NSD_SetState} $CbAutoLaunch $OptAutoLaunch
  ${NSD_CreateCheckbox} 0 50u 100% 12u "Create a desktop shortcut"
  Pop $CbDesktop
  ${NSD_SetState} $CbDesktop $OptDesktop
  ${NSD_CreateLabel} 0 70u 100% 28u "Personal settings, subscriptions and profiles are stored in $AppHome and are never read or modified by core sync."
  Pop $R1
  nsDialogs::Show
FunctionEnd

Function PageOptionsLeave
  ${NSD_GetState} $CbAutoLaunch $OptAutoLaunch
  ${NSD_GetState} $CbDesktop $OptDesktop
FunctionEnd

Section "-Prepare" SecPrepare
  SetShellVarContext current
  SetOutPath "$PLUGINSDIR"
  File /oname=process-control.ps1 "${PROCESS_SCRIPT_PATH}"
  File /oname=sync-core.ps1 "${SYNC_SCRIPT_PATH}"

  stop_ui_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\process-control.ps1" -Action StopUi -InstallDir "$INSTDIR" -CoreDir "$AppCoreDir" -GracefulTimeoutSec 15'
  nsExec::ExecToLog $R1
  Pop $0
  ${If} $0 != 0
    ${If} ${Silent}
      Abort "gpui-proxy is still running (exit code $0). Close it before installing or upgrading."
    ${Else}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "gpui-proxy is still running from $INSTDIR.$\r$\nPlease quit it from the system tray so it can stop its core and restore system proxy settings, then click Retry.$\r$\nClick Cancel to abort installation." /SD IDCANCEL IDRETRY stop_ui_retry
      Abort "Installation cancelled because gpui-proxy is still running."
    ${EndIf}
  ${EndIf}

  stop_core_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\process-control.ps1" -Action StopCore -InstallDir "$INSTDIR" -CoreDir "$AppCoreDir"'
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

  SetOutPath "$INSTDIR"
  File "${APP_EXE_PATH}"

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
  CreateShortcut "$SMPROGRAMS\gpui-proxy.lnk" "$INSTDIR\gpui-proxy.exe" "" "$INSTDIR\gpui-proxy.exe" 0

  ${If} $OptDesktop == ${BST_CHECKED}
    CreateShortcut "$DESKTOP\gpui-proxy.lnk" "$INSTDIR\gpui-proxy.exe" "" "$INSTDIR\gpui-proxy.exe" 0
  ${Else}
    Delete "$DESKTOP\gpui-proxy.lnk"
  ${EndIf}

  ${If} $OptAutoLaunch == ${BST_CHECKED}
    WriteRegStr HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}" '"$INSTDIR\gpui-proxy.exe"'
  ${Else}
    ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${If} $0 == '"$INSTDIR\gpui-proxy.exe"'
      DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${ElseIf} $0 == "$INSTDIR\gpui-proxy.exe"
      DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${EndIf}
  ${EndIf}

  WriteRegStr HKCU "${APP_KEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${APP_KEY}" "MihomoVersion" "${MIHOMO_VERSION}"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "gpui-proxy"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "MihomoVersion" "${MIHOMO_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "MihomoSha256" "${MIHOMO_SHA256}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "gpui-proxy"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\gpui-proxy.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Function .onInstFailed
  DetailPrint "Installation did not complete. Partially extracted UI files in $INSTDIR can be overwritten by running the installer again."
FunctionEnd

Function un.onInit
  !insertmacro InitCommonVars
  StrCpy $UnRemoveAutoLaunch ${BST_CHECKED}
  StrCpy $UnDeleteUserData ${BST_UNCHECKED}
FunctionEnd

Function un.OptionsPage
  nsDialogs::Create 1018
  Pop $R0
  ${If} $R0 == error
    Abort
  ${EndIf}
  !insertmacro MUI_HEADER_TEXT "Uninstall options" "Choose whether to remove auto-launch and user data."
  ${NSD_CreateCheckbox} 0 0 100% 12u "Remove auto-launch entry for this installation"
  Pop $UnCbRemoveRun
  ${NSD_SetState} $UnCbRemoveRun $UnRemoveAutoLaunch
  ${NSD_CreateCheckbox} 0 16u 100% 12u "Delete user data, profiles, subscriptions and logs"
  Pop $UnCbDeleteData
  ${NSD_SetState} $UnCbDeleteData $UnDeleteUserData
  ${NSD_CreateLabel} 0 36u 100% 28u "User data location: $AppHome$\r$\nLeave the second checkbox unchecked to preserve your data."
  Pop $R1
  nsDialogs::Show
FunctionEnd

Function un.OptionsPageLeave
  ${NSD_GetState} $UnCbRemoveRun $UnRemoveAutoLaunch
  ${NSD_GetState} $UnCbDeleteData $UnDeleteUserData
FunctionEnd

Section "Uninstall"
  SetShellVarContext current
  SetOutPath "$PLUGINSDIR"
  File /oname=process-control.ps1 "${PROCESS_SCRIPT_PATH}"

  un_stop_ui_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\process-control.ps1" -Action StopUi -InstallDir "$INSTDIR" -CoreDir "$AppCoreDir" -GracefulTimeoutSec 15'
  nsExec::ExecToLog $R1
  Pop $0
  ${If} $0 != 0
    ${If} ${Silent}
      Abort "gpui-proxy is still running (exit code $0). Close it from the tray so system proxy is restored, then run uninstall again."
    ${Else}
      MessageBox MB_RETRYCANCEL|MB_ICONEXCLAMATION "gpui-proxy is still running from $INSTDIR.$\r$\nPlease quit it from the system tray so it can restore system proxy settings, then click Retry.$\r$\nClick Cancel to leave gpui-proxy installed." /SD IDCANCEL IDRETRY un_stop_ui_retry
      Abort "Uninstall cancelled because gpui-proxy is still running."
    ${EndIf}
  ${EndIf}

  un_stop_core_retry:
  StrCpy $R1 '"$PowerShellExe" ${POWERSHELL_FLAGS} -File "$PLUGINSDIR\process-control.ps1" -Action StopCore -InstallDir "$INSTDIR" -CoreDir "$AppCoreDir"'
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

  ${If} $UnRemoveAutoLaunch == ${BST_CHECKED}
    ReadRegStr $0 HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${If} $0 == '"$INSTDIR\gpui-proxy.exe"'
      DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${ElseIf} $0 == "$INSTDIR\gpui-proxy.exe"
      DeleteRegValue HKCU "${RUN_KEY}" "${RUN_VALUE_NAME}"
    ${EndIf}
  ${EndIf}

  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  DeleteRegKey HKCU "${APP_KEY}"

  Delete "$SMPROGRAMS\gpui-proxy.lnk"
  Delete "$DESKTOP\gpui-proxy.lnk"

  Delete "$INSTDIR\gpui-proxy.exe"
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
  RMDir "$INSTDIR"

  ${If} $UnDeleteUserData == ${BST_CHECKED}
    ${If} $AppHome == "$APPDATA\gpui-proxy"
      RMDir /r "$AppHome"
      DetailPrint "Removed user data: $AppHome"
    ${EndIf}
  ${Else}
    DetailPrint "Preserved user data: $AppHome"
  ${EndIf}
SectionEnd
