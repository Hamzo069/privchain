; Inno Setup script – built by .github/workflows/release.yml
; Per-user install, no admin rights. User data lives in %LOCALAPPDATA%\PrivChain and is never touched.
#ifndef MyAppVersion
  #define MyAppVersion "0.0.0"
#endif

[Setup]
AppId={{6E0C8F4A-3B7D-4C5E-9A21-5F3D7B1C2E90}
AppName=PrivChain
AppVersion={#MyAppVersion}
AppPublisher=PrivChain
DefaultDirName={localappdata}\Programs\PrivChain
DisableProgramGroupPage=yes
DisableDirPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=PrivChain-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
UninstallDisplayIcon={app}\PrivChain.exe
SetupIconFile=assets\privchain.ico

[Languages]
Name: "de"; MessagesFile: "compiler:Languages\German.isl"

[Tasks]
Name: "desktopicon"; Description: "Desktop-Verknüpfung erstellen"; GroupDescription: "Verknüpfungen:"

[Files]
Source: "..\dist\PrivChain\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
; remove files of the previous version so nothing stale stays behind
Type: filesandordirs; Name: "{app}\_internal"

[Icons]
Name: "{autoprograms}\PrivChain"; Filename: "{app}\PrivChain.exe"
Name: "{autodesktop}\PrivChain"; Filename: "{app}\PrivChain.exe"; Tasks: desktopicon

[Run]
; also runs after a silent self-update, so the app restarts itself
Filename: "{app}\PrivChain.exe"; Description: "PrivChain starten"; Flags: nowait postinstall
