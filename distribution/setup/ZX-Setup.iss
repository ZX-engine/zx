; ZX Setup — genuine single-file Windows installer (Inno Setup 6).
; Product version and binary hash are injected by build-setup.ps1 so the
; installer always verifies exactly the packaged release. The public website
; links to the compiled Setup artifact, never to this source.

#ifndef ZXVersion
  #define ZXVersion "1.2.3"
#endif
#ifndef ZXExpectedSha
  #define ZXExpectedSha "0000000000000000000000000000000000000000000000000000000000000000"
#endif
#ifndef ZXAppId
  #define ZXAppId "{{8E4A9C3B-6D2F-4F2A-9B7E-2E7C1D4A5B61}"
#endif

[Setup]
AppId={#ZXAppId}
AppName=ZX
AppVersion={#ZXVersion}
AppVerName=ZX {#ZXVersion}
AppPublisher=ZX Engineering
DefaultDirName={localappdata}\Programs\ZX
DefaultGroupName=ZX
DisableProgramGroupPage=yes
DisableWelcomePage=no
OutputDir=output
OutputBaseFilename=ZX-Setup-{#ZXVersion}-x64
SetupIconFile=assets\zx.ico
UninstallDisplayIcon={app}\zx.exe
WizardStyle=modern
WizardImageFile=assets\wizard-large.bmp
WizardSmallImageFile=assets\wizard-small.bmp
WizardImageStretch=yes
Compression=lzma2/ultra64
SolidCompression=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesEnvironment=yes
CloseApplications=no
RestartApplications=no
UsePreviousAppDir=yes
AllowNoIcons=yes
ShowLanguageDialog=auto
VersionInfoVersion={#ZXVersion}.0
VersionInfoProductName=ZX
VersionInfoCompany=ZX Engineering
VersionInfoDescription=ZX Setup
VersionInfoProductVersion={#ZXVersion}
VersionInfoProductTextVersion={#ZXVersion}
VersionInfoOriginalFileName=ZX-Setup-{#ZXVersion}-x64.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "arabic"; MessagesFile: "compiler:Languages\Arabic.isl"

[Tasks]
Name: "path"; Description: "Add ZX to PATH so the `zx` command works in any terminal (recommended)"; GroupDescription: "Command line:"; Flags: checkedonce
Name: "skills"; Description: "Install the official ZX Skills pack for AI agents (recommended)"; GroupDescription: "AI coding agent:"

[Files]
Source: "payload\zx.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "payload\tools\zx-setup.ps1"; DestDir: "{app}\tools"; Flags: ignoreversion
Source: "payload\tools\zx-ai-integrations.ps1"; DestDir: "{app}\tools"; Flags: ignoreversion
Source: "payload\tools\zx-setup.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "payload\tools\zx-ai-integrations.ps1"; DestDir: "{tmp}"; Flags: dontcopy
Source: "payload\skills\*"; DestDir: "{code:GetSkillsDir}"; Flags: recursesubdirs createallsubdirs ignoreversion; Tasks: skills

[Icons]
Name: "{group}\Uninstall ZX"; Filename: "{uninstallexe}"

[UninstallDelete]
; Only delete files this installer generated outside the [Files] log. In
; particular, do not delete {app} wholesale: an older ZX layout may share the
; folder (for example {app}\bin) and must survive this uninstall.
Type: files; Name: "{app}\.zx-install.json"
Type: filesandordirs; Name: "{localappdata}\ZX\integrations\mcp-probe"
Type: files; Name: "{localappdata}\ZX\integrations\other-mcp-server.json"

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tools\zx-setup.ps1"" -Mode opencode-uninstall -AppDir ""{app}"" -ConfigPath ""{code:GetOpenCodeConfigPath}"" -LogPath ""{localappdata}\ZX\logs\uninstall-opencode.log"""; Flags: runhidden; RunOnceId: "ZXOpenCodeCleanup"
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\tools\zx-setup.ps1"" -Mode apps-uninstall -AppDir ""{app}"" -StatePath ""{localappdata}\ZX\setup-integrations.json"" -LogPath ""{localappdata}\ZX\logs\uninstall-integrations.log"""; Flags: runhidden; RunOnceId: "ZXAppsCleanup"

[Code]
const
  ZX_VERSION = '{#ZXVersion}';
  ZX_SHA256 = '{#ZXExpectedSha}';

var
  PreviousInstall: Boolean;
  OpenCodeConfigPath: String;
  BackupDir: String;
  VerificationFailed: Boolean;
  VerificationMessage: String;
  IntegrationSummary: String;
  IntegrationHasFailures: Boolean;
  ConnectPage: TWizardPage;
  AppList: TNewCheckListBox;
  DetectedSummaryLabel: TNewStaticText;
  WorkspaceEdit: TNewEdit;
  WorkspaceLabel: TNewStaticText;
  WorkspaceBrowse: TNewButton;
  DiscoveryPath, IntegrationResultPath, IntegrationStatePath: String;
  AppIds: array[0..6] of String;
  AppsSelectedByUser: Boolean;
  ConnectPagePopulated: Boolean;

function GetSkillsDir(Param: String): String;
var
  Location: String;
begin
  Location := ExpandConstant('{param:SkillsDir|}');
  if Location <> '' then
    Result := Location
  else
    Result := ExpandConstant('{localappdata}\ZX\skills');
end;

function DetectOpenCodeConfigPath: String;
var
  ParamOverride, Candidate, ProfileDir, LocalAppDataDir: String;
begin
  ParamOverride := ExpandConstant('{param:OpenCodeConfig|}');
  if ParamOverride <> '' then
  begin
    Result := ParamOverride;
    Exit;
  end;
  // InitializeSetup runs before Inno initialises path constants such as the
  // user profile. Read the environment directly here so interactive Setup
  // never fails with an unknown-constant error.
  ProfileDir := GetEnv('USERPROFILE');
  if ProfileDir <> '' then
  begin
    Candidate := ProfileDir + '\.config\opencode\opencode.jsonc';
    if FileExists(Candidate) then begin Result := Candidate; Exit; end;
    Candidate := ProfileDir + '\.config\opencode\opencode.json';
    if FileExists(Candidate) then begin Result := Candidate; Exit; end;
  end;
  LocalAppDataDir := GetEnv('LOCALAPPDATA');
  if LocalAppDataDir <> '' then
  begin
    Candidate := LocalAppDataDir + '\opencode\opencode.jsonc';
    if FileExists(Candidate) then begin Result := Candidate; Exit; end;
    Candidate := LocalAppDataDir + '\opencode\opencode.json';
    if FileExists(Candidate) then begin Result := Candidate; Exit; end;
  end;
  Result := '';
end;

function GetOpenCodeConfigPath(Param: String): String;
begin
  Result := DetectOpenCodeConfigPath;
end;

function HasOpenCodeConfig: Boolean;
begin
  Result := OpenCodeConfigPath <> '';
end;

procedure DumpHelperLog(const LogPath: String);
var
  Lines: TArrayOfString;
  I: Integer;
begin
  if not FileExists(LogPath) then Exit;
  if not LoadStringsFromFile(LogPath, Lines) then Exit;
  Log('--- ZX helper output ---');
  for I := 0 to GetArrayLength(Lines) - 1 do
    Log(Lines[I]);
end;

function RunHelper(Params: String): Boolean;
var
  ResultCode: Integer;
  Helper, PowerShell, HelperLog: String;
begin
  Helper := ExpandConstant('{tmp}\zx-setup.ps1');
  HelperLog := ExpandConstant('{tmp}\zx-helper.log');
  PowerShell := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  if not FileExists(Helper) then
  begin
    Log('ZX helper script is missing from the extracted Setup files.');
    Result := False;
    Exit;
  end;
  Result := Exec(PowerShell,
    '-NoProfile -ExecutionPolicy Bypass -File "' + Helper + '" ' + Params +
    ' -LogPath "' + HelperLog + '"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  if not Result then
  begin
    Log('Unable to run the ZX helper script.');
    Exit;
  end;
  DumpHelperLog(HelperLog);
  Result := (ResultCode = 0);
  if not Result then
    Log('ZX helper exited with code: ' + IntToStr(ResultCode));
end;

function PathContainsEntry(const Paths, Entry: String): Boolean;
begin
  Result := Pos(';' + Lowercase(Trim(Entry)) + ';',
    ';' + Lowercase(Paths) + ';') > 0;
end;

procedure AddUserPath;
var
  Current: String;
  AppDir: String;
begin
  AppDir := ExpandConstant('{app}');
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Current) then
    Current := '';
  if PathContainsEntry(Current, AppDir) then
    Exit;
  if Current <> '' then
    Current := Current + ';';
  Current := Current + AppDir;
  RegWriteStringValue(HKCU, 'Environment', 'Path', Current);
end;

function RemovePathEntry(const Current, Entry: String): String;
var
  Rest, Part, Value: String;
  Separator: Integer;
begin
  Value := '';
  Rest := Current;
  while Rest <> '' do
  begin
    Separator := Pos(';', Rest);
    if Separator = 0 then
    begin
      Part := Rest;
      Rest := '';
    end
    else
    begin
      Part := Copy(Rest, 1, Separator - 1);
      Rest := Copy(Rest, Separator + 1, Length(Rest));
    end;
    if (Trim(Part) <> '') and
       (Lowercase(Trim(Part)) <> Lowercase(Trim(Entry))) then
    begin
      if Value <> '' then
        Value := Value + ';';
      Value := Value + Part;
    end;
  end;
  Result := Value;
end;

procedure RemoveUserPath;
var
  Current: String;
begin
  if not RegQueryStringValue(HKCU, 'Environment', 'Path', Current) then
    Exit;
  RegWriteStringValue(HKCU, 'Environment', 'Path',
    RemovePathEntry(Current, ExpandConstant('{app}')));
end;

procedure WriteInstallMarker;
var
  Marker, Content: String;
begin
  Marker := ExpandConstant('{app}\.zx-install.json');
  Content :=
    '{' + #13#10 +
    '  "schema": 1,' + #13#10 +
    '  "product": "ZX",' + #13#10 +
    '  "version": "' + ZX_VERSION + '",' + #13#10 +
    '  "target": "windows-x64",' + #13#10 +
    '  "installer": "ZX-Setup"' + #13#10 +
    '}' + #13#10;
  if not SaveStringToFile(Marker, Content, False) then
    Log('Could not write the installation marker file.');
end;

function CheckInstallVerification: Boolean;
var
  Params: String;
  AppDir, SkillsDir: String;
begin
  AppDir := ExpandConstant('{app}');
  Params := '-Mode verify -AppDir "' + AppDir + '" -Version "' + ZX_VERSION +
    '" -ExpectedSha256 "' + ZX_SHA256 + '"';
  if WizardIsTaskSelected('path') then
    Params := Params + ' -ExpectPath';
  if WizardIsTaskSelected('skills') then
  begin
    SkillsDir := GetSkillsDir('');
    Params := Params + ' -SkillsDir "' + SkillsDir + '"';
  end;
  Result := RunHelper(Params);
end;

function AppGlyph(const Id: String): String;
begin
  if Id = 'claude-code' then Result := '✳'
  else if Id = 'codex' then Result := '⌘'
  else if Id = 'opencode' then Result := '>_'
  else if Id = 'claude-desktop' then Result := '▣'
  else if Id = 'cursor' then Result := '➤'
  else if Id = 'vscode' then Result := '</>'
  else Result := '+';
end;

function AppSection(const Id: String): String;
begin
  Result := 'app:' + Id;
end;

procedure BrowseWorkspace(Sender: TObject);
var
  Directory: String;
begin
  Directory := Trim(WorkspaceEdit.Text);
  if BrowseForFolder('Select the project workspace for ZX', Directory, True) then
    WorkspaceEdit.Text := Directory;
end;

// Setup reads the discovery/result hand-off file itself instead of using
// GetIniString: the Windows profile API behind GetIniString is ANSI and would
// corrupt non-ASCII user paths. LoadStringsFromFile decodes UTF-8, so the
// key/value sections produced by the PowerShell helper stay intact.
function ReadKeyValue(const FileName, Section, Key, Default: String): String;
var
  Lines: TArrayOfString;
  I, P: Integer;
  Line, CurrentSection, Name: String;
begin
  Result := Default;
  if (FileName = '') or (not FileExists(FileName)) then Exit;
  if not LoadStringsFromFile(FileName, Lines) then Exit;
  CurrentSection := '';
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Trim(Lines[I]);
    if (Line = '') or (Copy(Line, 1, 1) = ';') then Continue;
    if Copy(Line, 1, 1) = '[' then
    begin
      P := Pos(']', Line);
      if P > 1 then CurrentSection := Copy(Line, 2, P - 2);
      Continue;
    end;
    if CurrentSection <> Section then Continue;
    P := Pos('=', Line);
    if P = 0 then Continue;
    Name := Copy(Line, 1, P - 1);
    if Name <> Key then Continue;
    Result := Copy(Line, P + 1, Length(Line));
    Exit;
  end;
end;

function ReadAiValue(const Section, Key, Default: String): String;
begin
  Result := ReadKeyValue(DiscoveryPath, Section, Key, Default);
end;

procedure BuildConnectPage;
var
  I, DetectedCount, ReadyCount, ConnectedCount: Integer;
  Id, Name, Detail, Status, StatusText, Summary: String;
  Detected, Integrable, Connected: Boolean;
begin
  ConnectPage := CreateCustomPage(wpSelectTasks,
    'Connect ZX to your AI applications',
    'Setup inspected this PC and listed the supported AI applications below. Detected applications are selected automatically. ' +
    'Choose which ones should receive the ZX MCP server. Existing settings are preserved and every change is backed up.');
  ConnectPage.Surface.Height := ScaleY(286);

  AppList := TNewCheckListBox.Create(ConnectPage);
  AppList.Parent := ConnectPage.Surface;
  AppList.Left := 0;
  AppList.Top := 0;
  AppList.Width := ConnectPage.SurfaceWidth;
  AppList.Height := ScaleY(190);
  AppList.TabStop := True;
  AppList.WantTabs := True;
  AppList.ShowLines := False;

  DetectedSummaryLabel := TNewStaticText.Create(ConnectPage);
  DetectedSummaryLabel.Parent := ConnectPage.Surface;
  DetectedSummaryLabel.Left := 0;
  DetectedSummaryLabel.Top := ScaleY(198);
  DetectedSummaryLabel.Width := ConnectPage.SurfaceWidth;
  DetectedSummaryLabel.WordWrap := True;
  DetectedSummaryLabel.Font.Size := 8;
  DetectedSummaryLabel.Font.Color := $00666666;

  WorkspaceLabel := TNewStaticText.Create(ConnectPage);
  WorkspaceLabel.Parent := ConnectPage.Surface;
  WorkspaceLabel.Left := 0;
  WorkspaceLabel.Top := ScaleY(236);
  WorkspaceLabel.Width := ConnectPage.SurfaceWidth;
  WorkspaceLabel.Caption := 'Project workspace for ZX (optional; leave empty to use each app''s project folder):';

  WorkspaceEdit := TNewEdit.Create(ConnectPage);
  WorkspaceEdit.Parent := ConnectPage.Surface;
  WorkspaceEdit.Left := 0;
  WorkspaceEdit.Top := ScaleY(256);
  WorkspaceEdit.Width := ConnectPage.SurfaceWidth - ScaleX(95);
  WorkspaceEdit.Text := ExpandConstant('{param:WORKSPACE|}');

  WorkspaceBrowse := TNewButton.Create(ConnectPage);
  WorkspaceBrowse.Parent := ConnectPage.Surface;
  WorkspaceBrowse.Left := ConnectPage.SurfaceWidth - ScaleX(88);
  WorkspaceBrowse.Top := ScaleY(255);
  WorkspaceBrowse.Width := ScaleX(88);
  WorkspaceBrowse.Caption := 'Browse...';
  WorkspaceBrowse.OnClick := @BrowseWorkspace;


  DetectedSummaryLabel.Caption := 'Scanning this PC for supported AI applications...';
end;

procedure PopulateConnectPage;
var
  I, DetectedCount, ReadyCount, ConnectedCount: Integer;
  Id, Name, Detail, Status, StatusText, Summary, AppDir: String;
  Detected, Integrable, Connected: Boolean;
begin
  if ConnectPagePopulated then Exit;
  ConnectPagePopulated := True;
  DetectedSummaryLabel.Caption := 'Scanning this PC for supported AI applications...';
  DetectedSummaryLabel.Refresh;
  AppDir := ExpandConstant('{app}');
  if not RunHelper('-Mode discover -AppDir "' + AppDir + '" -ZxPath "' + AppDir + '\zx.exe" -ResultPath "' + DiscoveryPath + '"') then
    Log('AI application discovery did not complete; the page will show no detected apps.');
  DetectedCount := 0;
  ReadyCount := 0;
  ConnectedCount := 0;
  for I := 0 to 6 do
  begin
    Id := AppIds[I];
    Name := ReadAiValue(AppSection(Id), 'name', Id);
    Detected := ReadAiValue(AppSection(Id), 'detected', '0') = '1';
    Integrable := ReadAiValue(AppSection(Id), 'integrable', '0') = '1';
    Connected := ReadAiValue(AppSection(Id), 'connected', '0') = '1';
    Detail := ReadAiValue(AppSection(Id), 'detail', '');
    if Detected then DetectedCount := DetectedCount + 1;
    if Detected and Integrable then ReadyCount := ReadyCount + 1;
    if Detected and Connected then ConnectedCount := ConnectedCount + 1;
    if Id = 'other' then
      StatusText := 'manual setup'
    else if not Detected then
      StatusText := 'not detected'
    else if not Integrable then
      StatusText := 'detected - needs attention'
    else if Connected then
      StatusText := 'already connected'
    else
      StatusText := 'detected - ready';
    AppList.AddCheckBox(
      AppGlyph(Id) + '  ' + Name,
      StatusText,
      0, Detected and Integrable, (Detected and Integrable) or (Id = 'other'), False, False, nil);
  end;

  Summary := IntToStr(DetectedCount) + ' of 7 supported applications detected';
  if ReadyCount > 0 then
    Summary := Summary + ' - ' + IntToStr(ReadyCount) + ' ready to connect';
  if ConnectedCount > 0 then
    Summary := Summary + ' - ' + IntToStr(ConnectedCount) + ' already connected';
  Summary := Summary + '. Undetected applications are shown for reference only and are never modified.';
  DetectedSummaryLabel.Caption := Summary;
end;

procedure InitializeAppIds;
begin
  AppIds[0] := 'claude-code';
  AppIds[1] := 'codex';
  AppIds[2] := 'opencode';
  AppIds[3] := 'claude-desktop';
  AppIds[4] := 'cursor';
  AppIds[5] := 'vscode';
  AppIds[6] := 'other';
end;

function GetSelectedApps: String;
var
  I: Integer;
begin
  Result := ExpandConstant('{param:APPS|}');
  AppsSelectedByUser := False;
  if AppList <> nil then
  begin
    Result := '';
    for I := 0 to 6 do
      if AppList.Checked[I] then
      begin
        if Result <> '' then Result := Result + ',';
        Result := Result + AppIds[I];
      end;
    AppsSelectedByUser := True;
  end;
end;

function GetIntegrationWorkspace: String;
begin
  Result := Trim(ExpandConstant('{param:WORKSPACE|}'));
  if (Result = '') and (WorkspaceEdit <> nil) then
    Result := Trim(WorkspaceEdit.Text);
  if Result = '' then Result := '.';
end;

procedure ReadIntegrationResults;
var
  I: Integer;
  Id, Name, Status, Message, Section: String;
  SuccessCount, ActionCount, FailedCount: Integer;
begin
  IntegrationSummary := '';
  IntegrationHasFailures := False;
  SuccessCount := 0;
  ActionCount := 0;
  FailedCount := 0;
  if not FileExists(IntegrationResultPath) then Exit;
  for I := 0 to 6 do
  begin
    Id := AppIds[I];
    Section := AppSection(Id);
    Status := ReadKeyValue(IntegrationResultPath, Section, 'status', '');
    if Status = '' then Continue;
    Name := ReadKeyValue(IntegrationResultPath, Section, 'name', Id);
    Message := ReadKeyValue(IntegrationResultPath, Section, 'message', '');
    if Status = 'success' then SuccessCount := SuccessCount + 1
    else if Status = 'needs-action' then ActionCount := ActionCount + 1
    else if Status = 'failed' then
    begin
      FailedCount := FailedCount + 1;
      IntegrationHasFailures := True;
    end;
    if IntegrationSummary <> '' then
      IntegrationSummary := IntegrationSummary + #13#10;
    if Status = 'success' then
      IntegrationSummary := IntegrationSummary + '[OK] ' + Name
    else if Status = 'needs-action' then
      IntegrationSummary := IntegrationSummary + '[ACTION] ' + Name + ': restart the application, then confirm in its MCP panel'
    else
      IntegrationSummary := IntegrationSummary + '[FAILED] ' + Name + ': ' + Copy(Message, 1, 110);
  end;
  if (SuccessCount + ActionCount + FailedCount) > 0 then
  begin
    IntegrationSummary := 'Summary: ' + IntToStr(SuccessCount) + ' connected, ' +
      IntToStr(ActionCount) + ' need an application restart, ' +
      IntToStr(FailedCount) + ' failed.' + #13#10 + #13#10 + IntegrationSummary;
  end;
end;

procedure RunIntegration;
var
  Apps, Params: String;
begin
  Apps := GetSelectedApps;
  if Apps = '' then
  begin
    IntegrationSummary := 'No AI applications were selected. You can add ZX to an MCP client later with the installed zx.exe.';
    Exit;
  end;
  Params := '-Mode apps-install -AppDir "' + ExpandConstant('{app}') +
    '" -Apps "' + Apps + '" -Workspace "' + GetIntegrationWorkspace +
    '" -ResultPath "' + IntegrationResultPath +
    '" -StatePath "' + IntegrationStatePath + '"';
  if not RunHelper(Params) then
  begin
    IntegrationHasFailures := True;
    IntegrationSummary := 'ZX was installed, but the AI application linking step could not run. ' +
      'No application settings were changed by this step.';
    Exit;
  end;
  ReadIntegrationResults;
  Log('AI results file exists: ' + IntToStr(Ord(FileExists(IntegrationResultPath))));
  Log('AI integration summary length: ' + IntToStr(Length(IntegrationSummary)));
end;

procedure InitializeWizard;
begin
  InitializeAppIds;
  WizardForm.WelcomeLabel1.Caption := 'Install ZX';
  WizardForm.WelcomeLabel2.Caption :=
    'ZX is a local engineering engine for AI coding agents. Setup installs the ' +
    'command-line engine, adds it to PATH, can connect ZX to detected AI applications, ' +
    'and can install the official ZX Skills pack.' + #13#10 + #13#10 +
    'No manual PATH editing or file copying is required.';
  DiscoveryPath := ExpandConstant('{tmp}\zx-ai-discovery.ini');
  IntegrationResultPath := ExpandConstant('{tmp}\zx-ai-results.ini');
  IntegrationStatePath := ExpandConstant('{localappdata}\ZX\setup-integrations.json');
  if not WizardSilent then
    BuildConnectPage;
end;

function InitializeSetup: Boolean;
begin
  OpenCodeConfigPath := DetectOpenCodeConfigPath;
  ExtractTemporaryFile('zx-setup.ps1');
  ExtractTemporaryFile('zx-ai-integrations.ps1');
  Result := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppDir, Params, StampedBackup: String;
begin
  if CurStep = ssInstall then
  begin
    AppDir := ExpandConstant('{app}');
    if FileExists(AppDir + '\zx.exe') then
    begin
      StampedBackup := ExpandConstant('{localappdata}\ZX\.setup-backup-' +
        GetDateTimeString('yyyymmdd-hhnnss', '-', ':'));
      Params := '-Mode backup -AppDir "' + AppDir + '" -BackupDir "' + StampedBackup + '"';
      if RunHelper(Params) then
        BackupDir := StampedBackup
      else
        Log('Could not create a pre-update backup; continuing without a rollback point.');
    end;
  end;

  if CurStep = ssPostInstall then
  begin
    WriteInstallMarker;
    if WizardIsTaskSelected('path') then
      AddUserPath;
    RunIntegration;
    VerificationFailed := not CheckInstallVerification;
    if VerificationFailed then
    begin
      VerificationMessage := 'ZX was installed, but post-install verification did not pass.';
      // Remove the application links first: if the binary is rolled back, a
      // link to the new executable would be stale.
      RunHelper('-Mode apps-uninstall -AppDir "' + ExpandConstant('{app}') +
        '" -StatePath "' + IntegrationStatePath + '"');
      if BackupDir <> '' then
      begin
        RunHelper('-Mode rollback -AppDir "' + ExpandConstant('{app}') +
          '" -BackupDir "' + BackupDir + '"');
        VerificationMessage := VerificationMessage + #13#10 +
          'The previous installation was restored and the new AI application links were removed.';
      end;
      RemoveUserPath;
      MsgBox(VerificationMessage + #13#10 +
        'Please review the Setup log, then run Setup again or contact support.',
        mbError, MB_OK);
    end
    else
    begin
      if BackupDir <> '' then
        DelTree(BackupDir, True, True, True);
    end;
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (ConnectPage <> nil) and (CurPageID = ConnectPage.ID) then
    PopulateConnectPage;
  if CurPageID = wpFinished then
  begin
    if VerificationFailed then
      WizardForm.FinishedLabel.Caption :=
        'Setup finished with a verification warning.' + #13#10 +
        'See the message shown during installation and the Setup log.'
    else
    begin
      WizardForm.FinishedLabel.Caption :=
        'ZX ' + ZX_VERSION + ' is installed.' + #13#10 + #13#10 +
        'Open a new terminal and run "zx --version" to confirm the command works.';
      Log('AI summary at finished page: ' + IntToStr(Length(IntegrationSummary)));
      if IntegrationSummary <> '' then
      begin
        WizardForm.FinishedLabel.Caption :=
          WizardForm.FinishedLabel.Caption + #13#10 + #13#10 +
          'AI application connections:' + #13#10 + IntegrationSummary;
        WizardForm.AdjustLabelHeight(WizardForm.FinishedLabel);
        WizardForm.FinishedLabel.Refresh;
      end;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    RemoveUserPath;
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\ZX\Setup');
  end;
end;
