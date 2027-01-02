; Inno Setup script for Prosvet (installer\Prosvet.iss)
; Build (on a machine with Inno Setup 6+):
;   iscc.exe installer\Prosvet.iss
; Signing (optional, with a code-signing cert):
;   signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 dist\Prosvet\Prosvet.exe dist\Prosvet\Prosvet-cli.exe dist\Prosvet-Setup-1.1.10.exe
; Requires ..\dist\Prosvet\{Prosvet.exe,Prosvet-cli.exe,runtime\...} relative to this script.

#define MyAppName "Prosvet"
#define MyAppVersion "1.1.10"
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
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
VersionInfoVersion={#MyAppVersion}.0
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
Source: "..\dist\Prosvet\*"; DestDir: "{app}"; Excludes: "*.old,*.new,list-general-user.txt,list-exclude-user.txt,ipset-exclude-user.txt,.updated,ipset-all.txt.backup"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Запустить {#MyAppName}"; Flags: nowait postinstall skipifsilent
; Единая задача автозапуска (как в приложении): --start --minimized на Prosvet.exe
Filename: "{app}\Prosvet-cli.exe"; Parameters: "autostart on"; Flags: runhidden waituntilterminated; Tasks: autostart

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/IM Prosvet.exe /F /T"; Flags: runhidden; RunOnceId: "stop-prosvet"
Filename: "{app}\Prosvet-cli.exe"; Parameters: "doh off"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "doh-off"
Filename: "{app}\Prosvet-cli.exe"; Parameters: "hosts remove"; Flags: runhidden waituntilterminated skipifdoesntexist; RunOnceId: "hosts-remove"
Filename: "schtasks.exe"; Parameters: "/Delete /TN Prosvet /F"; Flags: runhidden; RunOnceId: "del-task"
Filename: "taskkill.exe"; Parameters: "/IM Prosvet-cli.exe /F"; Flags: runhidden; RunOnceId: "stop-cli"
Filename: "taskkill.exe"; Parameters: "/IM winws2.exe /F"; Flags: runhidden; RunOnceId: "stop-winws2"
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Remove-Item -LiteralPath (Join-Path $env:APPDATA 'Prosvet\update') -Recurse -Force -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated; RunOnceId: "del-update"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  // Останавливаем работающий Просвет (включая скрытый в трее) и его движки,
  // чтобы файлы не были заняты при обновлении поверх установленной версии.
  Exec('taskkill.exe', '/IM Prosvet-cli.exe /F /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM Prosvet.exe /F /T', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec('taskkill.exe', '/IM winws2.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);
  Result := '';
end;
