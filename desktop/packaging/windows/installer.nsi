; SPDX-License-Identifier: GPL-3.0-or-later
; Copyright (C) 2026 The Rahyab Authors
;
; Per-user installer for the Rahyab Windows app (no administrator rights).
; The optional TUN helper asks for administrator permission once, from inside
; the app, and installs itself under %ProgramFiles%\Rahyab\tun.
;
;   makensis /DVERSION=1.2.3 /DARCH=amd64 /DSRCDIR=..\..\stage /DOUTFILE=rahyab-setup.exe installer.nsi
;
; SRCDIR must contain: rahyab.exe rahyab-tun.exe wintun.dll LICENSE.txt
; NOTICE.txt THIRD_PARTY_LICENSES.txt MicrosoftEdgeWebview2Setup.exe

Unicode true
ManifestDPIAware true
SetCompressor /SOLID lzma
RequestExecutionLevel user

!ifndef VERSION
  !define VERSION "0.0.0"
!endif
!ifndef VERSION_NUMERIC
  !define VERSION_NUMERIC "0.0.0.0"
!endif
!ifndef ARCH
  !define ARCH "amd64"
!endif
!ifndef SRCDIR
  !define SRCDIR "stage"
!endif
!ifndef OUTFILE
  !define OUTFILE "rahyab-${VERSION}-windows-${ARCH}-setup.exe"
!endif

!define APPNAME   "Rahyab"
!define APPEXE    "rahyab.exe"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Rahyab"
; WebView2 Evergreen runtime client GUID
!define WV2KEY    "Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"

Name "${APPNAME}"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\Rahyab"
InstallDirRegKey HKCU "Software\Rahyab" "InstallDir"
BrandingText "Rahyab ${VERSION}"

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"

!define MUI_ICON   "icon.ico"
!define MUI_UNICON "icon.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${APPEXE}"
!define MUI_FINISHPAGE_RUN_TEXT "$(RunApp)"

!insertmacro MUI_PAGE_LICENSE "${SRCDIR}\LICENSE.txt"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

; Persian first: it is the default UI language of the app.
!insertmacro MUI_LANGUAGE "Farsi"
!insertmacro MUI_LANGUAGE "English"

LangString RunApp       ${LANG_FARSI}   "اجرای رهیاب"
LangString RunApp       ${LANG_ENGLISH} "Run Rahyab"
LangString NeedWin10    ${LANG_FARSI}   "رهیاب به ویندوز ۱۰ یا جدیدتر نیاز دارد."
LangString NeedWin10    ${LANG_ENGLISH} "Rahyab requires Windows 10 or later."
LangString WrongArch    ${LANG_FARSI}   "این نصب‌کننده برای معماری دیگری ساخته شده است. نسخهٔ مناسب رایانهٔ خود را دریافت کنید."
LangString WrongArch    ${LANG_ENGLISH} "This installer was built for a different processor architecture. Please download the matching version."
LangString InstallingWV ${LANG_FARSI}   "در حال نصب Microsoft WebView2…"
LangString InstallingWV ${LANG_ENGLISH} "Installing Microsoft WebView2…"
LangString WVFailed     ${LANG_FARSI}   "نصب WebView2 انجام نشد. رهیاب بدون آن اجرا نمی‌شود؛ پس از اتصال به اینترنت آن را از سایت مایکروسافت نصب کنید."
LangString WVFailed     ${LANG_ENGLISH} "WebView2 could not be installed. Rahyab needs it to run; install it from Microsoft's website once you are online."
LangString ShortcutDesc ${LANG_FARSI}   "رهیاب: اتصال WARP با روش‌های ضدسانسور"
LangString ShortcutDesc ${LANG_ENGLISH} "Rahyab: WARP with anti-censorship techniques"

VIProductVersion "${VERSION_NUMERIC}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductName"     "${APPNAME}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileDescription" "Rahyab installer"
VIAddVersionKey /LANG=${LANG_ENGLISH} "CompanyName"     "The Rahyab Authors"
VIAddVersionKey /LANG=${LANG_ENGLISH} "LegalCopyright"  "Copyright (C) 2026 The Rahyab Authors. GPL-3.0-or-later."
VIAddVersionKey /LANG=${LANG_ENGLISH} "FileVersion"     "${VERSION}"
VIAddVersionKey /LANG=${LANG_ENGLISH} "ProductVersion"  "${VERSION}"

Function .onInit
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "$(NeedWin10)"
    Abort
  ${EndIf}
  !if "${ARCH}" == "arm64"
    ${IfNot} ${IsNativeARM64}
      MessageBox MB_ICONSTOP "$(WrongArch)"
      Abort
    ${EndIf}
  !else
    ${If} ${IsNativeARM64}
    ${OrIfNot} ${RunningX64}
      MessageBox MB_ICONSTOP "$(WrongArch)"
      Abort
    ${EndIf}
  !endif
FunctionEnd

; Ask a running instance to quit cleanly (it restores the system proxy),
; then make sure nothing holds our files.
!macro StopApp
  ${If} ${FileExists} "$INSTDIR\${APPEXE}"
    ExecWait '"$INSTDIR\${APPEXE}" --quit'
    Sleep 2500
  ${EndIf}
  nsExec::Exec 'taskkill /F /IM ${APPEXE}'
  Pop $0
!macroend

Section "Rahyab" SecMain
  SectionIn RO
  !insertmacro StopApp

  SetOutPath "$INSTDIR"
  File "${SRCDIR}\rahyab.exe"
  File "${SRCDIR}\rahyab-tun.exe"
  File "${SRCDIR}\wintun.dll"
  File "${SRCDIR}\LICENSE.txt"
  File "${SRCDIR}\NOTICE.txt"
  File "${SRCDIR}\THIRD_PARTY_LICENSES.txt"

  ; WebView2: preinstalled on Windows 11; may be missing on Windows 10.
  ClearErrors
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\${WV2KEY}" "pv"
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    ReadRegStr $0 HKLM "SOFTWARE\${WV2KEY}" "pv"
  ${EndIf}
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    ReadRegStr $0 HKCU "Software\${WV2KEY}" "pv"
  ${EndIf}
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    DetailPrint "$(InstallingWV)"
    InitPluginsDir
    SetDetailsPrint none
    File "/oname=$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe" "${SRCDIR}\MicrosoftEdgeWebview2Setup.exe"
    SetDetailsPrint both
    ExecWait '"$PLUGINSDIR\MicrosoftEdgeWebview2Setup.exe" /silent /install' $1
    ${If} $1 != 0
      MessageBox MB_ICONEXCLAMATION "$(WVFailed)"
    ${EndIf}
  ${EndIf}

  CreateShortcut "$SMPROGRAMS\Rahyab.lnk" "$INSTDIR\${APPEXE}" "" "$INSTDIR\${APPEXE}" 0 SW_SHOWNORMAL "" "$(ShortcutDesc)"
  CreateShortcut "$DESKTOP\Rahyab.lnk"    "$INSTDIR\${APPEXE}" "" "$INSTDIR\${APPEXE}" 0 SW_SHOWNORMAL "" "$(ShortcutDesc)"

  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr   HKCU "Software\Rahyab" "InstallDir" "$INSTDIR"
  WriteRegStr   HKCU "${UNINSTKEY}" "DisplayName"     "${APPNAME}"
  WriteRegStr   HKCU "${UNINSTKEY}" "DisplayVersion"  "${VERSION}"
  WriteRegStr   HKCU "${UNINSTKEY}" "Publisher"       "The Rahyab Authors"
  WriteRegStr   HKCU "${UNINSTKEY}" "DisplayIcon"     "$INSTDIR\${APPEXE}"
  WriteRegStr   HKCU "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr   HKCU "${UNINSTKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr   HKCU "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINSTKEY}" "EstimatedSize" "$0"
SectionEnd

Function un.onInit
  !insertmacro MUI_UNGETLANGUAGE
FunctionEnd

Section "Uninstall"
  !insertmacro StopApp
  ; Restore the system proxy, remove autostart and (one UAC prompt, only if
  ; it was installed) the TUN helper.
  ExecWait '"$INSTDIR\${APPEXE}" --cleanup'

  Delete "$SMPROGRAMS\Rahyab.lnk"
  Delete "$DESKTOP\Rahyab.lnk"
  Delete "$INSTDIR\rahyab.exe"
  Delete "$INSTDIR\rahyab-tun.exe"
  Delete "$INSTDIR\wintun.dll"
  Delete "$INSTDIR\LICENSE.txt"
  Delete "$INSTDIR\NOTICE.txt"
  Delete "$INSTDIR\THIRD_PARTY_LICENSES.txt"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  ; WebView2 profile cache (settings and logs in %APPDATA%\Rahyab are kept).
  RMDir /r "$LOCALAPPDATA\Rahyab\WebView2"
  RMDir "$LOCALAPPDATA\Rahyab"

  DeleteRegKey HKCU "${UNINSTKEY}"
  DeleteRegKey HKCU "Software\Rahyab"
SectionEnd
