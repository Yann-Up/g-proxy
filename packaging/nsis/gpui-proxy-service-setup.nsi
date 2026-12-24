; gpui-proxy elevated P3 service installer/uninstaller (RequestExecutionLevel admin).
; Provides the M24 UI contract entry gpui-proxy-service-setup.exe:
;   --install-service | --repair-service | --upgrade-service  (and --uninstall-service for uninstall)
; Runs elevated with no wizard pages: PowerShell engine (service-setup.ps1) performs hash-verified
; staging into fixed ProgramFiles paths, protected DACLs on ProgramFiles and ProgramData, quoted
; OWN_PROCESS SCM registration, graceful stop/TUN cleanup on uninstall and verified rollback.
; On any non-zero engine exit code, NSIS preserves the non-zero process exit code and shows the
; truthful partial/rollback/UAC state rather than reporting complete success.

Unicode true
!include "LogicLib.nsh"
!include "FileFunc.nsh"

!ifdef CONFIG_NSH
  !include "${CONFIG_NSH}"
!endif

!ifndef APP_VERSION
  !error "APP_VERSION is required"
!endif
!ifndef APP_VI_VERSION
  !define APP_VI_VERSION "0.1.0.0"
!endif
!ifndef SERVICE_EXE_PATH
  !error "SERVICE_EXE_PATH is required"
!endif
!ifndef SERVICE_MANIFEST_PATH
  !error "SERVICE_MANIFEST_PATH is required"
!endif
!ifndef SERVICE_SCRIPT_PATH
  !error "SERVICE_SCRIPT_PATH is required"
!endif
!ifndef FETCH_CORE_SCRIPT_PATH
  !error "FETCH_CORE_SCRIPT_PATH is required"
!endif
!ifndef OUT_FILE
  !error "OUT_FILE is required"
!endif

Name "gpui-proxy-service-setup"
BrandingText "gpui-proxy-service-setup"
VIProductVersion "${APP_VI_VERSION}"
VIFileVersion "${APP_VI_VERSION}"
VIAddVersionKey "ProductName" "gpui-proxy-service-setup"
VIAddVersionKey "FileDescription" "gpui-proxy privileged service setup"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" ""

RequestExecutionLevel admin
ManifestDPIAware true
SetCompressor /SOLID lzma
AutoCloseWindow true
ShowInstDetails show

OutFile "${OUT_FILE}"

!ifdef ICON_PATH
  Icon "${ICON_PATH}"
!endif

Var /GLOBAL SetupAction

Function .onInit
  ${GetParameters} $R9

  StrCpy $SetupAction ""
  ${If} $R9 == "--install-service"
    StrCpy $SetupAction "Install"
  ${ElseIf} $R9 == "--repair-service"
    StrCpy $SetupAction "Repair"
  ${ElseIf} $R9 == "--upgrade-service"
    StrCpy $SetupAction "Upgrade"
  ${ElseIf} $R9 == "--uninstall-service"
    StrCpy $SetupAction "Uninstall"
  ${Else}
    MessageBox MB_OK|MB_ICONEXCLAMATION "Unsupported service setup arguments: '$R9'.$\r$\nExpected exactly one of --install-service, --repair-service, --upgrade-service or --uninstall-service. No changes were made." /SD IDOK
    SetErrorLevel 64
    Quit
  ${EndIf}
FunctionEnd

Section "-PrivilegedServiceSetup"
  SetOutPath "$PLUGINSDIR"
  File /oname=service-setup.ps1 "${SERVICE_SCRIPT_PATH}"
  File /oname=service-manifest.json "${SERVICE_MANIFEST_PATH}"
  File "${SERVICE_EXE_PATH}"
  File /oname=fetch-core.ps1 "${FETCH_CORE_SCRIPT_PATH}"

  IfFileExists "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" 0 +3
    StrCpy $R2 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    Goto +2
  StrCpy $R2 "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"

  StrCpy $R1 '"$R2" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$PLUGINSDIR\service-setup.ps1" -Action $SetupAction -PayloadDir "$PLUGINSDIR" -ManifestPath "$PLUGINSDIR\service-manifest.json" -CoreSourceDir "$EXEDIR\resources\core" -FetchCoreScriptPath "$PLUGINSDIR\fetch-core.ps1" -ResultPath "$PLUGINSDIR\service-setup-result.json"'
  nsExec::ExecToLog $R1
  Pop $0

  ${If} $0 == 0
    SetErrorLevel 0
    DetailPrint "SERVICE_SETUP_NSIS_OK action=$SetupAction"
  ${ElseIf} $0 == error
    StrCpy $R5 "PowerShell service-setup helper failed to launch (nsExec returned 'error'). No elevated service operation completed."
    DetailPrint "SERVICE_SETUP_NSIS_LAUNCH_FAILED action=$SetupAction nsExec=error"
    MessageBox MB_OK|MB_ICONEXCLAMATION "gpui-proxy service helper could not be launched (exit code 71). This is NOT a complete success.$\r$\n$\r$\n$R5" /SD IDOK
    SetErrorLevel 71
    Quit
  ${ElseIf} $0 == timeout
    StrCpy $R5 "PowerShell service-setup helper timed out (nsExec returned 'timeout'). Service completion is NOT confirmed."
    DetailPrint "SERVICE_SETUP_NSIS_TIMEOUT action=$SetupAction nsExec=timeout"
    MessageBox MB_OK|MB_ICONEXCLAMATION "gpui-proxy service helper timed out (exit code 72). This is NOT a complete success.$\r$\n$\r$\n$R5" /SD IDOK
    SetErrorLevel 72
    Quit
  ${Else}
    StrCpy $R5 "See the installer details log and service logs/last-service-setup.json for details."
    ${If} ${FileExists} "$PLUGINSDIR\service-setup-result.json"
      FileOpen $R6 "$PLUGINSDIR\service-setup-result.json" r
      ${If} $R6 != ""
        FileRead $R6 $R5
        FileClose $R6
      ${EndIf}
    ${EndIf}
    DetailPrint "SERVICE_SETUP_NSIS_FAILED exitCode=$0 action=$SetupAction result=$R5"
    MessageBox MB_OK|MB_ICONEXCLAMATION "gpui-proxy privileged service operation did not complete successfully (action $SetupAction, exit code $0). It is NOT a complete success.$\r$\n$\r$\n$R5" /SD IDOK
    SetErrorLevel $0
    Quit
  ${EndIf}
SectionEnd
