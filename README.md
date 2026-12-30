# Dọn Rác An Toàn — app PC Windows

Phiên bản 1.0.0. App dọn rác máy tính theo **danh sách trắng**: quét trước,
liệt kê từng nhóm kèm dung lượng, bạn tick chọn và xác nhận rồi chương trình
mới xóa. Tích hợp **AI phân tích sâu** theo kiểu AI làm cố vấn, chương trình
làm tay xóa — AI không bao giờ tự xóa được.

Cài đặt: chạy `DonRacAnToan-Setup.exe`. Cài xong luôn có biểu tượng
**Dọn Rác An Toàn** ngoài Desktop và trong Start Menu. Cài bản mới sẽ chép đè
bản cũ, không phát sinh nhiều app. Khi mở, app yêu cầu quyền quản trị
(Windows hỏi Yes/No) để dọn được cache hệ thống.

## Tính năng

### Tổng quan & Dọn rác
- Hiện các ổ cố định/USB, dung lượng trống, thanh mức dùng ổ C:, dung lượng
  Zalo media (chỉ để biết, **giữ nguyên**), trạng thái Hibernate.
- Quét và liệt kê các nhóm an toàn, tick chọn từng nhóm:
  - Cache Windows Update (tự bỏ qua nếu Windows đang chờ khởi động lại).
  - Cache bộ cập nhật Google/Cốc Cốc (crx_cache).
  - Cache Zalo + thư mục tạm Zalo + zip cập nhật Zalo.
    **Không bao giờ đụng media và Database Zalo.**
  - Bản Zalo cũ trong `Local\Programs\Zalo` (giữ bản mới nhất).
  - Bộ cài cập nhật `installer.exe`/`*-Setup.exe` cũ hơn 7 ngày.
  - File temp hệ thống cũ hơn 1 ngày (Temp người dùng, Temp Windows,
    `C:\Temp`, CrashDumps, Minidump); file đang khóa được bỏ qua.
  - File `.tmp`/`.temp` cũ hơn 7 ngày trong Downloads, Documents, Desktop,
    Pictures, Videos, Music.
  - Cache Chrome/Edge/Cốc Cốc (chỉ `Cache`, `Code Cache`, `GPUCache`
    trong `Default`/`Profile *`).
    **Không đụng cookie, mật khẩu, lịch sử, dấu trang.**
  - Thùng rác các ổ cố định; thư mục trống trong vùng dữ liệu an toàn.
  - Log Zoom; file tạm `rootfs.vhdx.tmp` của Claude.
- Hộp xác nhận hiện tổng dung lượng dự kiến trước khi xóa; nhật ký ghi
  dung lượng trống trước/sau và số file bị khóa/bỏ qua.
- Nút riêng **DISM dọn WinSxS** (cách chính thức của Windows, 5–20 phút)
  và nút tắt Hibernate, đều hỏi xác nhận riêng.

### Phân tích sâu AI
- Quét sâu **siêu dữ liệu**: thư mục con lớn nhất của AppData Roaming/Local,
  Windows, Program Files, Program Files (x86), ProgramData; tổng theo đuôi
  file; file lớn hơn 200 MB (chỉ đuôi + dung lượng + năm, không tên file);
  phần mềm đã cài theo dung lượng ước tính; Zalo media theo loại/năm/tuổi.
- Chọn **Gemini** (mặc định `gemini-2.5-flash`) hoặc **Groq**
  (mặc định `llama-3.3-70b-versatile`), sửa tên model được.
- AI trả lời tiếng Việt theo cấu trúc: tóm tắt, xóa an toàn, cân nhắc,
  không được đụng, ước tính giải phóng, cảnh báo.
- Chương trình tự kiểm tra mọi đường dẫn AI nhắc tới: đường dẫn thuộc vùng
  cấm hoặc không có trong dữ liệu quét sẽ bị gắn cờ cảnh báo ngay dưới
  kết quả. AI chỉ đưa văn bản cố vấn; việc xóa chỉ diễn ra ở tab dọn rác
  với danh sách trắng.
- Chưa có khóa: dùng **phân tích offline theo quy tắc** (ghi rõ không phải AI).

#### Lấy khóa API miễn phí
- Gemini: vào Google AI Studio (aistudio.google.com) → Get API key →
  tạo khóa miễn phí.
- Groq: vào console.groq.com → API Keys → tạo khóa miễn phí.
- Dán khóa vào app, bấm **Lưu khóa** rồi **Kiểm tra khóa**.
  Mỗi người dùng khóa của chính mình; app không kèm sẵn khóa nào.

#### Quyền riêng tư khi dùng AI
- Chỉ gửi siêu dữ liệu: đường dẫn thư mục, dung lượng, số file, đuôi file,
  năm sửa. **Không đọc, không gửi nội dung file.**
- Tên người dùng/đường dẫn hồ sơ được che thành `%USERPROFILE%` trước khi gửi.
- Khóa API lưu **mã hóa DPAPI** trong `%APPDATA%\DonRacAnToan\settings.json`
  trên chính máy của bạn, hiện dạng dấu chấm, không ghi vào nhật ký,
  không nhúng vào file cài đặt.

### Zalo Media Backup
Mặc định **giữ nguyên media Zalo trên ổ C:**. Khi bạn chủ động bấm nút:
1. **Giai đoạn 1:** sao chép media sang ổ Backup (tự tìm ổ có nhãn Backup
   hoặc nhập ký tự ổ), sao lưu kèm Database lịch sử chat, kiểm chứng đủ
   số file/dung lượng, đổi tên bản gốc thành `media.old-…`, tạo junction để
   Zalo vẫn dùng như cũ. Bản gốc vẫn giữ để kiểm tra.
2. Mở Zalo kiểm tra ảnh/video/file cũ.
3. **Giai đoạn 2:** xóa bản gốc `media.old` để giải phóng ổ C: (hỏi xác nhận,
   yêu cầu đóng Zalo, ổ Backup phải đang cắm đúng ký tự).

Nếu ổ Backup là USB rời: phải luôn cắm ổ và giữ nguyên ký tự ổ mỗi lần dùng
Zalo; rút ổ ra thì media không xem được cho tới khi cắm lại.

### Nhật ký
Xem nhật ký trong app và lưu ra Desktop (`Ket-qua-don-rac-an-toan.txt`).

## Ranh giới an toàn (không bao giờ xóa)
- `Windows\System32`, `Windows\Installer`, `WinSxS`, `pagefile.sys`,
  `ProgramData\Package Cache`, Prefetch.
- Media và Database Zalo (trừ `media\temp` và zip cập nhật trong
  `media\update`).
- Gốc hồ sơ trình duyệt, cookie, mật khẩu, lịch sử, dấu trang.
- OneDrive; thư mục ẩn/hệ thống/junction khi quét thư mục trống.
- Mọi đường dẫn đều qua kiểm tra vùng cấm ngay trước khi xóa, kể cả khi
  AI đề xuất.

## Dành cho người build
- App chỉ dùng thư viện chuẩn Python (Tkinter). Logic kiểm thử:
  `python -m unittest discover -s tests -v` (chạy được trên Linux).
- Tạo icon: `python tools/make_icon.py` (cần Pillow).
- Đóng gói: `pyinstaller --noconfirm DonRacAnToan.spec` →
  `dist/DonRacAnToan.exe`; bộ cài: Inno Setup với `installer.iss` →
  `Output/DonRacAnToan-Setup.exe`.
- GitHub Actions (`.github/workflows/build-windows.yml`) tự build và phát
  hành bản `pc-latest` khi đẩy lên nhánh main.
