Unicode true

####
## Please note: Template replacements don't work in this file. They are provided with default defines like
## mentioned underneath.
## If the keyword is not defined, "wails_tools.nsh" will populate them.
## If they are defined here, "wails_tools.nsh" will not touch them. This allows you to use this project.nsi manually
## from outside of Wails for debugging and development of the installer.
##
## For development first make a wails nsis build to populate the "wails_tools.nsh":
## > wails build --target windows/amd64 --nsis
## Then you can call makensis on this file with specifying the path to your binary:
## For a AMD64 only installer:
## > makensis -DARG_WAILS_AMD64_BINARY=..\..\bin\app.exe
## For a ARM64 only installer:
## > makensis -DARG_WAILS_ARM64_BINARY=..\..\bin\app.exe
## For a installer with both architectures:
## > makensis -DARG_WAILS_AMD64_BINARY=..\..\bin\app-amd64.exe -DARG_WAILS_ARM64_BINARY=..\..\bin\app-arm64.exe
####
## The following information is taken from the wails_tools.nsh file, but they can be overwritten here.
####
## !define INFO_PROJECTNAME    "my-project" # Default "CloudflareBestIP"
## !define INFO_COMPANYNAME    "My Company" # Default "Sinspired"
## !define INFO_PRODUCTNAME    "My Product Name" # Default "My Product"
## !define INFO_PRODUCTVERSION "1.0.0"     # Default "0.1.0"
## !define INFO_COPYRIGHT      "(c) Now, My Company" # Default "© 2026, Sinspired"
###
## !define PRODUCT_EXECUTABLE  "Application.exe"      # Default "${INFO_PROJECTNAME}.exe"
## !define UNINST_KEY_NAME     "UninstKeyInRegistry"  # Default "${INFO_COMPANYNAME}${INFO_PRODUCTNAME}"
####
## !define REQUEST_EXECUTION_LEVEL "admin"            # Default "admin"  see also https://nsis.sourceforge.io/Docs/Chapter4.html
## !define WAILS_INSTALL_SCOPE     "user"             # Default "machine" - set to "user" for per-user install ($LOCALAPPDATA) without UAC prompt
####
## Version resource values must contain exactly four numeric components.
!ifndef INFO_PRODUCTVERSION_NUMERIC
    !define INFO_PRODUCTVERSION_NUMERIC "0.1.0.60000"
!endif
!ifndef INFO_PRODUCTNAME
    !define INFO_PRODUCTNAME "Cloudflare Best IP"
!endif
!if "${INFO_PRODUCTNAME}" == ""
    !undef INFO_PRODUCTNAME
    !define INFO_PRODUCTNAME "Cloudflare Best IP"
!endif

## Include the wails tools
####
!include "wails_tools.nsh"

VIProductVersion "${INFO_PRODUCTVERSION_NUMERIC}"
VIFileVersion    "${INFO_PRODUCTVERSION_NUMERIC}"

VIAddVersionKey "CompanyName"     "${INFO_COMPANYNAME}"
VIAddVersionKey "FileDescription" "${INFO_PRODUCTNAME} Installer"
VIAddVersionKey "ProductVersion"  "${INFO_PRODUCTVERSION}"
VIAddVersionKey "FileVersion"     "${INFO_PRODUCTVERSION}"
VIAddVersionKey "LegalCopyright"  "${INFO_COPYRIGHT}"
VIAddVersionKey "ProductName"     "${INFO_PRODUCTNAME}"

# Enable HiDPI support. https://nsis.sourceforge.io/Reference/ManifestDPIAware
ManifestDPIAware true

!include "MUI.nsh"

!define MUI_ICON "..\icon.ico"
!define MUI_UNICON "..\icon.ico"
# !define MUI_WELCOMEFINISHPAGE_BITMAP "resources\leftimage.bmp" #Include this to add a bitmap on the left side of the Welcome Page. Must be a size of 164x314
!define MUI_FINISHPAGE_NOAUTOCLOSE # Wait on the INSTFILES page so the user can take a look into the details of the installation steps
!define MUI_ABORTWARNING # This will warn the user if they exit from the installer.

!insertmacro MUI_PAGE_WELCOME # Welcome to the installer page.
# !insertmacro MUI_PAGE_LICENSE "resources\eula.txt" # Adds a EULA page to the installer

!define MUI_DIRECTORYPAGE_VERIFYONLEAVE
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE "DirectoryLeave"
!insertmacro MUI_PAGE_DIRECTORY # In which folder install page.

!insertmacro MUI_PAGE_INSTFILES # Installing page.
!insertmacro MUI_PAGE_FINISH # Finished installation page.

!insertmacro MUI_UNPAGE_INSTFILES # Uninstalling page

!insertmacro MUI_LANGUAGE "English" # Set the Language of the installer

## The following two statements can be used to sign the installer and the uninstaller. The path to the binaries are provided in %1
#!uninstfinalize 'signtool --file "%1"'
#!finalize 'signtool --file "%1"'

Name "${INFO_PRODUCTNAME}"
OutFile "..\..\..\bin\${INFO_PROJECTNAME}-${ARCH}-installer.exe" # Name of the installer's file.


; Installation directory suffix.
; Keep the same directory structure as the default installation directory.

!if "${WAILS_INSTALL_SCOPE}" == "user"
    !define INSTALL_DIR_SUFFIX "Programs\${INFO_PRODUCTNAME}"
    InstallDir "$LOCALAPPDATA\Programs\${INFO_PRODUCTNAME}\"
!else
    !define INSTALL_DIR_SUFFIX "${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}"
    InstallDir "$PROGRAMFILES64\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}\"
!endif

ShowInstDetails show # This will always show the installation details.


; Variables used by installation and uninstallation.

Var ORIGINAL_INSTALL_DIR
Var APP_PROCESS_CHECK_RESULT

; Automatically append the appropriate installation directory
; when the selected installation directory is a drive root.
;
; User installation:
;   D:\ -> D:\Programs\${INFO_PRODUCTNAME}
;
; Machine installation:
;   D:\ -> D:\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}

Function NormalizeInstallDir

    ; Remove trailing directory separators, except for drive roots.
normalize_trim_loop:

    StrLen $R0 $INSTDIR
    StrCmp $R0 3 normalize_check_root

    StrCpy $R1 $INSTDIR 1 -1
    StrCmp $R1 "\" normalize_trim
    StrCmp $R1 "/" normalize_trim normalize_check_root

normalize_trim:

    StrCpy $INSTDIR $INSTDIR -1
    Goto normalize_trim_loop

normalize_check_root:

    ; Check whether the selected directory is a drive root.
    StrLen $R0 $INSTDIR
    StrCmp $R0 3 0 normalize_done

    StrCpy $R1 $INSTDIR 1 1
    StrCmp $R1 ":" 0 normalize_done

    StrCpy $R2 $INSTDIR 1 2
    StrCmp $R2 "\" normalize_drive_root
    StrCmp $R2 "/" normalize_drive_root normalize_done

normalize_drive_root:

    ; Append the installation directory suffix.
    StrCpy $R3 $INSTDIR 2
    StrCpy $INSTDIR "$R3\${INSTALL_DIR_SUFFIX}"

normalize_done:

FunctionEnd


; Check whether the selected installation directory is safe.
;
; Allowed:
;   1. Non-existing directory.
;   2. Existing empty directory.
;   3. Existing installation directory containing both
;      PRODUCT_EXECUTABLE and uninstall.exe.
;
; Other non-empty directories are rejected.
;
; $R2 = 0: Safe
; $R2 = 1: Directory is not empty or is invalid.

Function CheckInstallDir

    StrCpy $R2 "0"

    ; Treat a directory containing both application executable and
    ; uninstaller as an existing installation. Avoid registry matching:
    ; Wails writes the uninstall entry in the 64-bit registry view, while
    ; custom reads can otherwise use a different view.
    IfFileExists "$INSTDIR\${PRODUCT_EXECUTABLE}" 0 check_dir_contents
    IfFileExists "$INSTDIR\uninstall.exe" allow_existing_install check_dir_contents

check_dir_contents:

    ; Check whether the selected directory exists.
    IfFileExists "$INSTDIR\." check_existing_directory
    IfFileExists "$INSTDIR" directory_not_empty directory_not_found

check_existing_directory:

    ; Check whether the directory is empty.
    ; FileFunc.nsh is included by wails_tools.nsh.
    ${DirState} "$INSTDIR" $R2

    StrCmp $R2 "0" directory_safe
    StrCmp $R2 "1" directory_not_empty

    ; If the directory exists but cannot be enumerated,
    ; reject it instead of assuming it is empty.
    Goto directory_not_empty

directory_not_empty:

    StrCpy $R2 "1"
    Return

directory_not_found:

    StrCpy $R2 "0"
    Return

directory_safe:

    StrCpy $R2 "0"
    Return

allow_existing_install:

    StrCpy $R2 "0"

FunctionEnd


; Detect a running application without forcibly terminating it.
; tasklist is part of Windows. Its CSV output starts with a quote when a
; matching process exists; the localized "no tasks" message does not.
; Avoid StrFunc here: its generated helper uses Call and is not valid from
; an uninstaller function unless a separate un-prefixed helper is generated.
; Failure to inspect processes is treated as unsafe.
!macro CHECK_APP_PROCESS_BODY
    StrCpy $APP_PROCESS_CHECK_RESULT "0"

    nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\tasklist.exe" /FI "IMAGENAME eq ${PRODUCT_EXECUTABLE}" /FO CSV /NH'
    Pop $R4 ; tasklist exit code
    Pop $R5 ; tasklist output

    StrCmp $R4 "0" check_app_process_output
    StrCpy $APP_PROCESS_CHECK_RESULT "2"
    Return

check_app_process_output:
    StrCpy $R6 $R5 1
    StrCmp $R6 "$\"" check_app_process_found check_app_process_done

check_app_process_found:
    StrCpy $APP_PROCESS_CHECK_RESULT "1"

check_app_process_done:
!macroend

Function CheckAppProcess
    !insertmacro CHECK_APP_PROCESS_BODY
FunctionEnd

Function un.CheckAppProcess
    !insertmacro CHECK_APP_PROCESS_BODY
FunctionEnd


; Validate the directory and confirm the final installation path
; when the user clicks the Next button on the directory page.

Function DirectoryLeave

    ; Check the directory verification result.
    GetInstDirError $R3

    StrCmp $R3 "0" directory_path_valid
    StrCmp $R3 "1" directory_path_invalid
    StrCmp $R3 "2" directory_insufficient_space

    Goto directory_path_invalid

directory_path_invalid:

    MessageBox MB_OK|MB_ICONSTOP \
        "The selected installation directory is invalid."

    Abort

directory_insufficient_space:

    MessageBox MB_OK|MB_ICONSTOP \
        "There is not enough free space on the selected drive."

    Abort

directory_path_valid:

    ; Keep the original directory in case the user declines.
    StrCpy $ORIGINAL_INSTALL_DIR $INSTDIR

    ; Normalize installation directory.
    Call NormalizeInstallDir

    ; Validate the normalized installation directory.
    Call CheckInstallDir

    StrCmp $R2 "0" directory_contents_valid

    ; Restore the original directory.
    StrCpy $INSTDIR $ORIGINAL_INSTALL_DIR

    MessageBox MB_OK|MB_ICONSTOP \
        "The selected installation directory is not empty.$\r$\n$\r$\nPlease select an empty directory or the existing installation directory."

    Abort

directory_contents_valid:

    ; Confirm the final installation directory.
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 \
        "The application will be installed to:$\r$\n$\r$\n$INSTDIR$\r$\n$\r$\nIs this installation path OK?" \
        IDYES directory_leave_ok

    ; Restore the original directory if the user declines.
    StrCpy $INSTDIR $ORIGINAL_INSTALL_DIR

    Abort

directory_leave_ok:

FunctionEnd


Function .onInit

    !insertmacro wails.checkArchitecture

FunctionEnd

Section

    ; Normalize installation directory.
    ; Also handles silent installation with /D=...

    Call NormalizeInstallDir

    ; Validate installation directory again before installation.
    Call CheckInstallDir

    StrCmp $R2 "0" install_dir_valid

    IfSilent silent_install_dir_invalid gui_install_dir_invalid

silent_install_dir_invalid:

    ; Exit code 66 means invalid installation directory.
    SetErrorLevel 66
    Abort

gui_install_dir_invalid:

    MessageBox MB_OK|MB_ICONSTOP \
        "The selected installation directory is not empty.$\r$\n$\r$\nPlease select an empty directory or the existing installation directory."

    Abort

install_dir_valid:

    ; Do not replace an executable that is currently running.
    Call CheckAppProcess
    StrCmp $APP_PROCESS_CHECK_RESULT "0" install_app_not_running
    StrCmp $APP_PROCESS_CHECK_RESULT "1" install_app_running install_process_check_failed

install_app_running:
    MessageBox MB_OK|MB_ICONEXCLAMATION \
        "${INFO_PRODUCTNAME} is currently running. Close the application and run the installer again."
    Abort

install_process_check_failed:
    MessageBox MB_OK|MB_ICONSTOP \
        "Unable to determine whether ${INFO_PRODUCTNAME} is running. Installation was cancelled for safety."
    Abort

install_app_not_running:
    !insertmacro wails.setShellContext

    !insertmacro wails.webview2runtime

    SetOutPath $INSTDIR

    !insertmacro wails.files

    CreateShortcut "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"
    CreateShortCut "$DESKTOP\${INFO_PRODUCTNAME}.lnk" "$INSTDIR\${PRODUCT_EXECUTABLE}"

    !insertmacro wails.associateFiles
    !insertmacro wails.associateCustomProtocols

    !insertmacro wails.writeUninstaller
SectionEnd

Section "uninstall"

    !insertmacro wails.setShellContext

    ; Refuse to uninstall while the application is running. Do not force-kill
    ; it: the user may have an active scan or unsaved configuration.
    Call un.CheckAppProcess
    StrCmp $APP_PROCESS_CHECK_RESULT "0" uninstall_app_not_running
    StrCmp $APP_PROCESS_CHECK_RESULT "1" uninstall_app_running uninstall_process_check_failed

uninstall_app_running:
    MessageBox MB_OK|MB_ICONEXCLAMATION \
        "${INFO_PRODUCTNAME} is currently running. Close the application and run the uninstaller again."
    Abort

uninstall_process_check_failed:
    MessageBox MB_OK|MB_ICONSTOP \
        "Unable to determine whether ${INFO_PRODUCTNAME} is running. Uninstallation was cancelled for safety."
    Abort

uninstall_app_not_running:

    ; Basic sanity check: the application executable and this uninstaller
    ; must both exist in the installation directory. Do not require an
    ; uninstall-registry match; registry view differences can reject a valid
    ; Wails installation.
    IfFileExists "$INSTDIR\${PRODUCT_EXECUTABLE}" 0 uninstall_dir_invalid
    IfFileExists "$INSTDIR\uninstall.exe" 0 uninstall_dir_invalid
    Goto uninstall_dir_valid

uninstall_dir_invalid:
    MessageBox MB_OK|MB_ICONSTOP \
        "The application files could not be found in the installation directory. No files or folders were deleted."
    Abort

uninstall_dir_valid:

    ; Offer independent cleanup choices for user data. These directories are
    ; outside $INSTDIR and are deliberately preserved during silent uninstall.
    ; The default answer is No for both prompts.
    IfSilent uninstall_after_user_data_prompts
    IfFileExists "$APPDATA\${PRODUCT_EXECUTABLE}\." uninstall_ask_webview_data uninstall_ask_scan_data

uninstall_ask_webview_data:
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 \
        "Do you also want to delete the WebView2 user data? This may remove WebView2 cookies, local storage, and cached website data.$\r$\n$\r$\n$APPDATA\${PRODUCT_EXECUTABLE}" \
        IDYES uninstall_delete_webview_data
    Goto uninstall_ask_scan_data

uninstall_delete_webview_data:
    RMDir /r "$APPDATA\${PRODUCT_EXECUTABLE}"

uninstall_ask_scan_data:
    IfFileExists "$LOCALAPPDATA\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}\data\." uninstall_confirm_scan_data uninstall_after_user_data_prompts

uninstall_confirm_scan_data:
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 \
        "Do you also want to delete the application's scan data? This includes IP lists, downloaded source files, caches, scan results, and exports. Settings are not included.$\r$\n$\r$\n$LOCALAPPDATA\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}\data" \
        IDYES uninstall_delete_scan_data
    Goto uninstall_after_user_data_prompts

uninstall_delete_scan_data:
    RMDir /r "$LOCALAPPDATA\${INFO_COMPANYNAME}\${INFO_PRODUCTNAME}\data"

uninstall_after_user_data_prompts:

    ; Remove known application binaries and shortcuts after the basic
    ; installation-file check and optional user-data cleanup decisions.
    Delete "$INSTDIR\${PRODUCT_EXECUTABLE}"
    Delete "$INSTDIR\${PRODUCT_EXECUTABLE}.old.*"

    Delete "$SMPROGRAMS\${INFO_PRODUCTNAME}.lnk"
    Delete "$DESKTOP\${INFO_PRODUCTNAME}.lnk"

    !insertmacro wails.unassociateFiles
    !insertmacro wails.unassociateCustomProtocols
    !insertmacro wails.deleteUninstaller

    ; Move the current directory outside the install tree before removing it.
    SetOutPath "$TEMP"

    ; Silent uninstall is conservative: remove known program files only,
    ; and leave all other files/folders untouched.
    IfSilent uninstall_keep_remaining

    ; The default answer is No. Yes removes every remaining item in $INSTDIR.
    MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 \
        "Do you also want to completely remove the installation directory?$\r$\n$\r$\n$INSTDIR$\r$\n$\r$\nYes deletes ALL remaining files and folders inside this directory, including files you added yourself. No preserves them." \
        IDYES uninstall_remove_all

uninstall_keep_remaining:
    RMDir "$INSTDIR"
    Goto uninstall_finished

uninstall_remove_all:
    ; Retry locked-file cleanup on reboot only for elevated machine installs.
    ; NSIS requires administrator rights for /REBOOTOK on Windows.
    !if "${REQUEST_EXECUTION_LEVEL}" == "admin"
        RMDir /r /REBOOTOK "$INSTDIR"
    !else
        RMDir /r "$INSTDIR"
    !endif

uninstall_finished:

SectionEnd
