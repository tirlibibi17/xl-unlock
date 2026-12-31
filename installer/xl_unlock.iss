; Inno Setup 6 script for xl-unlock.
; Built by GitHub Actions:  iscc /DMyAppVersion=1.2.3 installer\xl_unlock.iss
; Expects dist\XlUnlock.exe (PyInstaller output) and xl_unlock.ico.

#ifndef MyAppVersion
  #define MyAppVersion "0.0.0"
#endif
#define MyAppName "xl-unlock"
#define MyAppExe "XlUnlock.exe"
#define MyAppUrl "https://github.com/tirlibibi17/xl-unlock"

[Setup]
AppId={{14332A0B-0AB8-4CEE-BA70-6196AE1F45BB}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher=tirlibibi17
AppPublisherURL={#MyAppUrl}
AppSupportURL={#MyAppUrl}/issues
AppUpdatesURL={#MyAppUrl}/releases
; Per-user install by default: no admin rights needed (works on locked-down PCs).
; The first page lets an admin choose "all users" instead.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
DefaultDirName={autopf}\xl-unlock
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
SetupIconFile=..\xl_unlock.ico
UninstallDisplayIcon={app}\{#MyAppExe}
UninstallDisplayName={#MyAppName}
OutputDir=..\dist
OutputBaseFilename=XlUnlock-Setup-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; Adding the install folder to Path changes the environment
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[CustomMessages]
english.PathTask=Add xl-unlock to the Path (run "XlUnlock" from any terminal)
french.PathTask=Ajouter xl-unlock au Path (lancer « XlUnlock » depuis un terminal)
english.DesktopTask=Create a desktop shortcut
french.DesktopTask=Créer un raccourci sur le bureau
english.LaunchApp=Start xl-unlock now
french.LaunchApp=Lancer xl-unlock maintenant

[Tasks]
Name: "addtopath"; Description: "{cm:PathTask}"
Name: "desktopicon"; Description: "{cm:DesktopTask}"; Flags: unchecked

[Files]
Source: "..\dist\{#MyAppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExe}"; Description: "{cm:LaunchApp}"; Flags: nowait postinstall skipifsilent

[Code]
const EnvKeyUser = 'Environment';
      EnvKeyMachine = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

function EnvRoot(): Integer;
begin
  // All-users install writes the machine Path, per-user the user Path
  if IsAdminInstallMode() then Result := HKEY_LOCAL_MACHINE
  else Result := HKEY_CURRENT_USER;
end;

function EnvSubkey(): String;
begin
  if IsAdminInstallMode() then Result := EnvKeyMachine else Result := EnvKeyUser;
end;

function PathList(): String;
var
  Value: String;
begin
  if not RegQueryStringValue(EnvRoot(), EnvSubkey(), 'Path', Value) then Value := '';
  Result := Value;
end;

// Is {app} already one of the entries in Path? (case-insensitive, whole entry)
function PathHasApp(): Boolean;
var
  Haystack: String;
begin
  Haystack := ';' + Uppercase(PathList()) + ';';
  Result := Pos(';' + Uppercase(ExpandConstant('{app}')) + ';', Haystack) > 0;
end;

procedure AddToPath();
var
  Value: String;
begin
  if PathHasApp() then Exit;
  Value := PathList();
  if (Value <> '') and (Value[Length(Value)] <> ';') then Value := Value + ';';
  Value := Value + ExpandConstant('{app}');
  RegWriteExpandStringValue(EnvRoot(), EnvSubkey(), 'Path', Value);
end;

procedure RemoveFromPath();
var
  Value, Found: String;
  P: Integer;
begin
  Value := ';' + PathList() + ';';
  Found := ';' + ExpandConstant('{app}') + ';';
  P := Pos(Uppercase(Found), Uppercase(Value));
  if P = 0 then Exit;
  Delete(Value, P, Length(Found) - 1);        // leave one separator
  Value := Copy(Value, 2, Length(Value) - 2); // trim the guard semicolons
  RegWriteExpandStringValue(EnvRoot(), EnvSubkey(), 'Path', Value);
end;

procedure StopRunningApp();
var
  ResultCode: Integer;
begin
  // A CLI is rarely running, but a self-update could hold the exe
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#MyAppExe}', '', SW_HIDE,
       ewWaitUntilTerminated, ResultCode);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopRunningApp();
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if WizardIsTaskSelected('addtopath') then AddToPath()
    else RemoveFromPath();      // unticking on an upgrade removes it
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    StopRunningApp();
    RemoveFromPath();
  end;
end;
