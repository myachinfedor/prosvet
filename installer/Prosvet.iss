; Inno Setup script for Prosvet (installer\Prosvet.iss)
; Build (on a machine with Inno Setup 6+):
;   iscc.exe installer\Prosvet.iss
; Signing (optional, with a code-signing cert):
;   signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 dist\Prosvet\Prosvet.exe dist\Prosvet\Prosvet-cli.exe dist\Prosvet-Setup-1.0.11.exe
; Requires ..\dist\Prosvet\{Prosvet.exe,Prosvet-cli.exe,runtime\...} relative to this script.

#define MyAppName "Prosvet"
#define MyAppVersion "1.0.11"
#define MyAppPublisher "Prosvet"
#define MyAppExeName "Prosvet.exe"

[Setup]
AppId={{7F2C5D9A-3B1E-4C8E-9D6F-2A4B6C8D0E12}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\Prosvet
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=Prosvet-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\assets\prosvet.ico
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"

[Tasks]
Name: "desktopicon"; Description: "Ярлык на рабочем столе"; GroupDescription: "Дополнительно:"; Flags: unchecked
Name: "autostart"; Description: "Запускать при входе в Windows (задача планировщика)"; GroupDescription: "Дополнительно:"; Flags: unchecked

[Files]
Source: "..\dist\Prosvet\*"; DestDir: "{app}"; Excludes: "*.old,*.new"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Запустить {#MyAppName}"; Flags: nowait postinstall skipifsilent
Filename: "schtasks.exe"; Parameters: "/Create /TN Prosvet /TR ""{app}\{#MyAppExeName}"" /RL HIGHEST /SC ONLOGON /F"; Flags: runhidden; Tasks: autostart

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/IM Prosvet.exe /F /T"; Flags: runhidden; RunOnceId: "stop-prosvet"
Filename: "{app}\Prosvet-cli.exe"; Parameters: "doh off"; Flags: runhidden waituntilterminated; RunOnceId: "doh-off"
Filename: "{app}\Prosvet-cli.exe"; Parameters: "hosts remove"; Flags: runhidden waituntilterminated; RunOnceId: "hosts-remove"
Filename: "schtasks.exe"; Parameters: "/Delete /TN Prosvet /F"; Flags: runhidden; RunOnceId: "del-task"
Filename: "taskkill.exe"; Parameters: "/IM Prosvet-cli.exe /F"; Flags: runhidden; RunOnceId: "stop-cli"
Filename: "taskkill.exe"; Parameters: "/IM winws2.exe /F"; Flags: runhidden; RunOnceId: "stop-winws2"
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Remove-Item -LiteralPath (Join-Path $env:APPDATA 'Prosvet\update') -Recurse -Force -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated; RunOnceId: "del-update"
