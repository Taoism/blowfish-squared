; Blowfish² for AdiIRC — installer (Inno Setup 6.4+). Built by build.ps1:
;   ISCC /DAppVersion=0.2.0 /DPluginDir=..\build\plugin /DHelperDir=..\src\SetupHelper\bin\Release\net48 /O..\build installer\blowfish2-setup.iss
; {app} is AdiIRC's settings folder (the one with config.ini): next to AdiIRC.exe for a portable copy, else
; %LOCALAPPDATA%\AdiIRC. The plugin goes to {app}\Plugins and is registered in config.ini by Blowfish2Setup.exe
; (a small helper that edits config.ini without changing its encoding or anything else).

#ifndef AppVersion
  #define AppVersion "0.2.0"
#endif
#ifndef PluginDir
  #define PluginDir "..\build\plugin"
#endif
#ifndef HelperDir
  #define HelperDir "..\src\SetupHelper\bin\Release\net48"
#endif

[Setup]
; keep this AppId: new versions replace older ones in place
AppId={{6F0E4C55-2B1D-4C8E-9A57-3D7E2B1F0A92}
AppName=Blowfish² for AdiIRC
AppVersion={#AppVersion}
AppVerName=Blowfish² for AdiIRC {#AppVersion}
AppPublisher=Taoism
VersionInfoVersion={#AppVersion}
DefaultDirName={localappdata}\AdiIRC
AppendDefaultDirName=no
DirExistsWarning=no
UsePreviousAppDir=yes
DisableProgramGroupPage=yes
CreateUninstallRegKey=yes
Uninstallable=yes
UninstallFilesDir={app}\Plugins\Blowfish2
UninstallDisplayName=Blowfish² for AdiIRC
; portable AdiIRC copies often live under Program Files
PrivilegesRequired=admin
UsedUserAreasWarning=no
WizardStyle=modern
OutputBaseFilename=Blowfish2-for-AdiIRC-{#AppVersion}-setup
Compression=lzma2/max
SolidCompression=yes
MinVersion=10.0

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
SelectDirLabel3=Choose AdiIRC's settings folder: the folder with AdiIRC's config.ini. For a portable AdiIRC that is the folder of AdiIRC.exe; otherwise it is %LOCALAPPDATA%\AdiIRC.
SelectDirBrowseLabel=The plugin goes into the Plugins folder inside it.

[Files]
; the helper for setup itself (run from {tmp}) and for uninstalling
Source: "{#HelperDir}\Blowfish2Setup.exe"; Flags: dontcopy
Source: "{#HelperDir}\Blowfish2Setup.exe"; DestDir: "{app}\Plugins\Blowfish2"; Flags: ignoreversion
Source: "{#PluginDir}\Fish2.dll"; DestDir: "{app}\Plugins"; Flags: ignoreversion
Source: "{#PluginDir}\Fish2.Core.dll"; DestDir: "{app}\Plugins"; Flags: ignoreversion
; other plugins may use BouncyCastle too: replaced only by a newer version, removed only when nothing else needs it
Source: "{#PluginDir}\BouncyCastle.Cryptography.dll"; DestDir: "{app}\Plugins"; Flags: sharedfile
Source: "..\README.md"; DestDir: "{app}\Plugins\Blowfish2"; Flags: ignoreversion

[Code]
var
  Folders: TArrayOfString;
  Running: TArrayOfBoolean;
  FolderPage: TInputOptionWizardPage;

function HelperRun(const Helper, Params: string; var Lines: TArrayOfString): Integer;
var
  Output: TExecOutput;
  Code: Integer;
begin
  Result := -1;
  SetArrayLength(Lines, 0);
  if ExecAndCaptureOutput(Helper, Params, '', SW_HIDE, ewWaitUntilTerminated, Code, Output) then
  begin
    Result := Code;
    Lines := Output.StdOut;
  end;
end;

function SetupHelper: string;
begin
  Result := ExpandConstant('{tmp}\Blowfish2Setup.exe');
end;

procedure FindFolders;
var
  Lines: TArrayOfString;
  I, N, P: Integer;
  Rest: string;
begin
  ExtractTemporaryFile('Blowfish2Setup.exe');
  HelperRun(SetupHelper, 'list', Lines);
  SetArrayLength(Folders, GetArrayLength(Lines));
  SetArrayLength(Running, GetArrayLength(Lines));
  N := 0;
  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    P := Pos('|', Lines[I]);
    if P > 1 then
    begin
      Folders[N] := Copy(Lines[I], 1, P - 1);
      Rest := Copy(Lines[I], P + 1, Length(Lines[I]));
      Running[N] := Pos('running', Rest) = 1;
      N := N + 1;
    end;
  end;
  SetArrayLength(Folders, N);
  SetArrayLength(Running, N);
end;

procedure InitializeWizard;
var
  I, Pick: Integer;
  Caption: string;
begin
  FindFolders;
  FolderPage := CreateInputOptionPage(wpWelcome, 'Which AdiIRC?',
    'Blowfish² is installed into the AdiIRC whose settings folder you choose.',
    'These AdiIRC settings folders were found on this computer (the plugin goes into the Plugins folder inside):',
    True, False);
  Pick := -1;
  for I := 0 to GetArrayLength(Folders) - 1 do
  begin
    Caption := Folders[I];
    if Running[I] then
      Caption := Caption + '   (running now)';
    FolderPage.Add(Caption);
    if (WizardForm.PrevAppDir <> '') and (CompareText(RemoveBackslashUnlessRoot(WizardForm.PrevAppDir), Folders[I]) = 0) then
      Pick := I;
  end;
  FolderPage.Add('Another folder (choose it on the next page)');
  if Pick < 0 then
    Pick := 0;
  // a folder given on the command line (/DIR=...) wins
  if ExpandConstant('{param:DIR|}') <> '' then
    Pick := GetArrayLength(Folders);
  FolderPage.SelectedValueIndex := Pick;
end;

function OtherFolderChosen: Boolean;
begin
  Result := FolderPage.SelectedValueIndex >= GetArrayLength(Folders);
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = wpSelectDir) and not OtherFolderChosen;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  Lines: TArrayOfString;
  Dir: string;
begin
  Result := True;
  if (CurPageID = FolderPage.ID) and not OtherFolderChosen then
    WizardForm.DirEdit.Text := Folders[FolderPage.SelectedValueIndex];
  if CurPageID = wpSelectDir then
  begin
    Dir := WizardForm.DirEdit.Text;
    if not FileExists(AddBackslash(Dir) + 'config.ini') then
      Result := MsgBox('There is no config.ini in' + #13#10 + Dir + #13#10#13#10 +
        'That does not look like an AdiIRC settings folder. Install there anyway? (AdiIRC must then be set up to load Plugins\Fish2.dll by hand.)',
        mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
  end;
  if CurPageID = wpReady then
  begin
    // AdiIRC rewrites config.ini when it closes: it must not run while the plugin is registered
    Dir := WizardForm.DirEdit.Text;
    while HelperRun(SetupHelper, 'running "' + Dir + '"', Lines) = 1 do
    begin
      if WizardSilent then
      begin
        Log('AdiIRC is running with ' + Dir + '; not installing.');
        Result := False;
        Exit;
      end;
      if MsgBox('AdiIRC is running with these settings:' + #13#10 + Dir + #13#10#13#10 +
        'Close AdiIRC, then click Retry.', mbInformation, MB_RETRYCANCEL) <> IDRETRY then
      begin
        Result := False;
        Exit;
      end;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Lines: TArrayOfString;
  Code: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    Code := HelperRun(ExpandConstant('{app}\Plugins\Blowfish2\Blowfish2Setup.exe'), 'register "' + ExpandConstant('{app}') + '"', Lines);
    if Code <> 0 then
      MsgBox('The plugin was copied, but could not be added to AdiIRC''s config.ini (code ' + IntToStr(Code) + ').' + #13#10 +
        'In AdiIRC: File › Plugins › Install, and pick ' + ExpandConstant('{app}\Plugins\Fish2.dll') + '.', mbError, MB_OK);
  end;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := 'AdiIRC settings folder:' + NewLine + Space + WizardForm.DirEdit.Text + NewLine + NewLine +
    'Files:' + NewLine + Space + 'Plugins\Fish2.dll, Fish2.Core.dll, BouncyCastle.Cryptography.dll' + NewLine + NewLine +
    'config.ini gets Plugins\Fish2.dll under [Plugins] (a copy is kept as config.ini.before-blowfish2).' + NewLine +
    'Your Blowfish² identity and keys (fish2.dat) are kept when updating or uninstalling.' + NewLine + NewLine +
    'Start AdiIRC afterwards and type /fsq for the commands.';
end;

// ---------------- uninstall ----------------

function InitializeUninstall: Boolean;
var
  Lines: TArrayOfString;
begin
  Result := True;
  while HelperRun(ExpandConstant('{app}\Plugins\Blowfish2\Blowfish2Setup.exe'), 'running "' + ExpandConstant('{app}') + '"', Lines) = 1 do
  begin
    if UninstallSilent then
    begin
      Result := False;
      Exit;
    end;
    if MsgBox('AdiIRC is running with the settings in' + #13#10 + ExpandConstant('{app}') + #13#10#13#10 +
      'Close AdiIRC, then click Retry.', mbInformation, MB_RETRYCANCEL) <> IDRETRY then
    begin
      Result := False;
      Exit;
    end;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Lines: TArrayOfString;
begin
  if CurUninstallStep = usUninstall then
    HelperRun(ExpandConstant('{app}\Plugins\Blowfish2\Blowfish2Setup.exe'), 'unregister "' + ExpandConstant('{app}') + '"', Lines);
end;
