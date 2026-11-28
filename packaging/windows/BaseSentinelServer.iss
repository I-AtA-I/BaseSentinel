#ifndef AppPayloadDir
  #define AppPayloadDir "..\..\dist\windows-server"
#endif
#ifndef MariaDbDir
  #define MariaDbDir "..\..\dist\windows-server\mariadb"
#endif

#define AppName "BaseSentinel Server"
#define AppVersion "0.1.0"
#define AppPublisher "BaseSentinel"
#define AppExe "BaseSentinelServer.exe"

[Setup]
AppId={{AD1FEFE3-1373-43B6-8BD7-0E27C085318F}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\BaseSentinel Server
DefaultGroupName=BaseSentinel Server
UninstallDisplayIcon={app}\{#AppExe}
OutputBaseFilename=BaseSentinel-Server-Setup
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
MinVersion=10.0.19041
WizardStyle=modern
SetupIconFile={#AppPayloadDir}\BaseSentinel.ico
Compression=lzma2
SolidCompression=yes
DisableProgramGroupPage=yes
CloseApplications=no

[Files]
Source: "{#AppPayloadDir}\BaseSentinelServer\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#MariaDbDir}\*"; DestDir: "{app}\mariadb"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Uninstall BaseSentinel Server"; Filename: "{uninstallexe}"

[Run]
Filename: "{code:WebUrl}"; Description: "Open the BaseSentinel web interface"; Flags: postinstall shellexec skipifsilent; Check: ProvisioningSucceeded

[UninstallRun]
Filename: "{app}\{#AppExe}"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "BaseSentinelServerCleanup"

[Code]
{ ------------------------------------------------------------------------- }
{ Unattended installation                                                    }
{                                                                            }
{ The installer copies the program and a bundled MariaDB, then runs          }
{ "BaseSentinelServer.exe install", which sets up the database (unless this  }
{ computer already has it), the configuration, the first administrator and   }
{ the start-at-boot task. Nothing needs to be typed on a command line.       }
{                                                                            }
{ Silent installs read their answers from the command line:                  }
{   /AdminUser=name /AdminPassword=secret [/Port=5000] [/ListenAll=1]        }
{ On an upgrade (a configuration file already exists) nothing is asked.      }
{ ------------------------------------------------------------------------- }

var
  AccessPage: TInputOptionWizardPage;
  PortPage: TInputQueryWizardPage;
  AdminPage: TInputQueryWizardPage;
  ProvisionOk: Boolean;

function ConfigPath(): String;
begin
  Result := ExpandConstant('{commonappdata}\BaseSentinel\Server\.env');
end;

function SetupLogPath(): String;
begin
  Result := ExpandConstant('{commonappdata}\BaseSentinel\Server\Logs\setup.log');
end;

function IsUpgrade(): Boolean;
begin
  Result := FileExists(ConfigPath());
end;

function CommandLineValue(const Name: String): String;
begin
  Result := ExpandConstant('{param:' + Name + '|}');
end;

function ListenAllValue(): Boolean;
begin
  if WizardSilent then
    Result := CommandLineValue('ListenAll') = '1'
  else
    Result := AccessPage.SelectedValueIndex = 1;
end;

function PortValue(): String;
begin
  if WizardSilent then
    Result := CommandLineValue('Port')
  else
    Result := PortPage.Values[0];
  Result := Trim(Result);
  if Result = '' then
    Result := '5000';
end;

function AdminUserValue(): String;
begin
  if WizardSilent then
    Result := CommandLineValue('AdminUser')
  else
    Result := AdminPage.Values[0];
  Result := Lowercase(Trim(Result));
end;

function AdminPasswordValue(): String;
begin
  if WizardSilent then
    Result := CommandLineValue('AdminPassword')
  else
    Result := AdminPage.Values[1];
end;

function IsPrintableAscii(const S: String): Boolean;
var
  I: Integer;
begin
  Result := True;
  for I := 1 to Length(S) do
    if (Ord(S[I]) < 32) or (Ord(S[I]) > 126) then
      Result := False;
end;

function IsValidUserName(const S: String): Boolean;
var
  I: Integer;
  C: Char;
begin
  Result := (Length(S) >= 3) and (Length(S) <= 64);
  for I := 1 to Length(S) do
  begin
    C := S[I];
    if not (((C >= 'a') and (C <= 'z')) or ((C >= '0') and (C <= '9')) or (C = '.') or (C = '_') or (C = '-')) then
      Result := False;
  end;
end;

{ The Check functions return an empty string when the answer is usable,
  otherwise a sentence that says what is wrong. }
function CheckPort(): String;
var
  Port: Integer;
begin
  Result := '';
  Port := StrToIntDef(PortValue(), 0);
  if (Port < 1) or (Port > 65535) then
    Result := 'The port must be a number between 1 and 65535.';
end;

function CheckAdmin(): String;
begin
  Result := '';
  if not IsValidUserName(AdminUserValue()) then
    Result := 'The administrator user name must have 3-64 characters: letters a-z, digits, dot, dash or underscore.'
  else if Length(AdminPasswordValue()) < 12 then
    Result := 'The administrator password must contain at least 12 characters.'
  else if not IsPrintableAscii(AdminPasswordValue()) then
    Result := 'The administrator password may only contain standard keyboard characters (no accented letters).';
end;

function CheckAnswers(): String;
begin
  Result := '';
  if IsUpgrade() then
    Exit;
  Result := CheckPort();
  if Result = '' then
    Result := CheckAdmin();
end;

procedure InitializeWizard;
begin
  AccessPage := CreateInputOptionPage(wpSelectDir,
    'Network access', 'Who should be able to open the BaseSentinel web interface?',
    'Choose where connections are accepted from. You can change this later.',
    True, False);
  AccessPage.Add('Only this computer (recommended when a reverse proxy runs on this computer)');
  AccessPage.Add('Other computers on my network (opens the port in Windows Firewall)');
  AccessPage.SelectedValueIndex := 0;

  PortPage := CreateInputQueryPage(AccessPage.ID,
    'Web interface port', 'Which port should the web interface use?',
    'The default is fine unless another program already uses it.');
  PortPage.Add('Port:', False);
  PortPage.Values[0] := '5000';

  AdminPage := CreateInputQueryPage(PortPage.ID,
    'Administrator account', 'Create the first administrator',
    'This account signs in to the BaseSentinel web interface. The password needs at least 12 characters.');
  AdminPage.Add('User name:', False);
  AdminPage.Add('Password:', True);
  AdminPage.Add('Repeat password:', True);
  AdminPage.Values[0] := 'admin';
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if (PageID = AccessPage.ID) or (PageID = PortPage.ID) or (PageID = AdminPage.ID) then
    Result := IsUpgrade();
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Problem: String;
begin
  Result := True;
  Problem := '';
  if CurPageID = PortPage.ID then
    Problem := CheckPort()
  else if CurPageID = AdminPage.ID then
  begin
    Problem := CheckAdmin();
    if (Problem = '') and (AdminPage.Values[1] <> AdminPage.Values[2]) then
      Problem := 'The two passwords do not match.';
  end;
  if Problem <> '' then
  begin
    MsgBox(Problem, mbError, MB_OK);
    Result := False;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';

  { Silent installs skip the pages, so check the command-line answers here. }
  if WizardSilent then
    Result := CheckAnswers();
  if Result <> '' then
    Exit;

  { Stop the running server and database so their files can be replaced. }
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/End /TN "BaseSentinel Server"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /T /IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\net.exe'), 'stop BaseSentinelDB', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

function JsonEscape(const S: String): String;
begin
  Result := S;
  StringChangeEx(Result, '\', '\\', True);
  StringChangeEx(Result, '"', '\"', True);
end;

function BoolText(Value: Boolean): String;
begin
  if Value then
    Result := 'true'
  else
    Result := 'false';
end;

function BuildAnswers(): String;
var
  Host: String;
begin
  if IsUpgrade() then
  begin
    { Nothing is asked on an upgrade: keep the existing settings and administrator. }
    Result := '{}';
    Exit;
  end;
  if ListenAllValue() then
    Host := '0.0.0.0'
  else
    Host := '127.0.0.1';
  Result :=
    '{"admin_username":"' + JsonEscape(AdminUserValue()) + '",' +
    '"admin_password":"' + JsonEscape(AdminPasswordValue()) + '",' +
    '"listen_host":"' + Host + '",' +
    '"listen_port":' + PortValue() + ',' +
    '"open_firewall":' + BoolText(ListenAllValue()) + '}';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AnswersPath: String;
  ResultCode: Integer;
  Started: Boolean;
begin
  if CurStep <> ssPostInstall then
    Exit;

  WizardForm.StatusLabel.Caption := 'Setting up the database and starting the BaseSentinel server (this can take a minute)...';
  WizardForm.FileNameLabel.Caption := '';

  AnswersPath := ExpandConstant('{tmp}\bs-answers.json');
  SaveStringToFile(AnswersPath, BuildAnswers(), False);
  Started := Exec(ExpandConstant('{app}\{#AppExe}'), 'install --answers-file "' + AnswersPath + '"', '',
    SW_HIDE, ewWaitUntilTerminated, ResultCode);
  DeleteFile(AnswersPath);  { it contains the administrator password }

  ProvisionOk := Started and (ResultCode = 0);
  if not ProvisionOk then
    SuppressibleMsgBox('The files were installed, but the server could not be set up.' + #13#10#13#10 +
      'Details: ' + SetupLogPath(), mbError, MB_OK, IDOK);
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = wpFinished) and not ProvisionOk then
    WizardForm.FinishedLabel.Caption :=
      'The files were installed, but the server could not be set up.' + #13#10#13#10 +
      'Run this installer again after fixing the problem described in:' + #13#10 + SetupLogPath();
end;

function ProvisioningSucceeded(): Boolean;
begin
  Result := ProvisionOk;
end;

{ The port as saved by the setup (also correct after an upgrade). }
function WebUrl(Unused: String): String;
var
  Lines: TArrayOfString;
  I: Integer;
  Port, Line: String;
begin
  Port := '5000';
  if LoadStringsFromFile(ConfigPath(), Lines) then
    for I := 0 to GetArrayLength(Lines) - 1 do
    begin
      Line := Lines[I];
      if Pos('BASESENTINEL_SERVER_PORT=', Line) = 1 then
      begin
        Port := Line;
        Delete(Port, 1, Length('BASESENTINEL_SERVER_PORT='));
        StringChangeEx(Port, '"', '', True);
        Port := Trim(Port);
      end;
    end;
  Result := 'http://127.0.0.1:' + Port + '/';
end;
