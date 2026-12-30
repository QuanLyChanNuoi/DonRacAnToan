; Bộ cài Dọn Rác An Toàn (Inno Setup 6)
; Cài cho người dùng hiện tại (không cần quyền Administrator khi cài;
; app tự yêu cầu quyền quản trị khi chạy để dọn cache hệ thống),
; luôn tạo biểu tượng ngoài Desktop, có mục trong Start Menu và gỡ cài đặt.
; Biên dịch: ISCC.exe installer.iss  ->  Output\DonRacAnToan-Setup.exe

#define MyAppName "Dọn Rác An Toàn"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "Dọn Rác An Toàn"
#define MyAppExeName "DonRacAnToan.exe"

[Setup]
; AppId cố định để cài bản mới chép đè bản cũ, không phát sinh nhiều app.
AppId={{B2837A5D-A9F3-43A2-AFA2-7260EC7E6FF9}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\DonRacAnToan
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=Output
OutputBaseFilename=DonRacAnToan-Setup
SetupIconFile=app.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
; Đóng app đang chạy trước khi chép đè khi cập nhật
CloseApplications=yes
RestartApplications=no

[Languages]
; Inno Setup bản chuẩn không kèm tiếng Việt; dùng tiếng Anh cho trình cài.
; Giao diện phần mềm vẫn hoàn toàn tiếng Việt.
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
; Không có ô chọn: biểu tượng Desktop luôn được tạo (xem mục [Icons]).

[Files]
Source: "dist\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{autoprograms}\Gỡ cài đặt {#MyAppName}"; Filename: "{uninstallexe}"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Mở {#MyAppName} ngay"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Chỉ xóa file chương trình; dữ liệu/cài đặt trong %APPDATA%\DonRacAnToan
; (gồm khóa API đã mã hóa DPAPI) được giữ lại để cài lại không mất.
; Người dùng tự xóa thư mục đó nếu muốn xóa hẳn.
Type: files; Name: "{app}\{#MyAppExeName}"
