# CTFd Dynamic Cloner

Tool Python clone toàn bộ challenge mà token CTFd của bạn được phép xem, tự chia thư mục theo category do organizer đặt, tải given files nếu có, và ghi thông tin challenge vào `README.md` trong từng thư mục challenge.

## Cấu trúc output

```text
exported_ctf/
├── Web/
│   └── Login Page/
│       ├── README.md
│       └── source.zip
├── Pwn/
│   └── Baby Overflow/
│       ├── README.md
│       ├── chall
│       └── libc.so.6
└── Crypto/
    └── Easy RSA/
        ├── README.md
        └── output.txt
```

## Cài đặt

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Trên Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Cách dùng

Khuyến nghị để token trong biến môi trường:

```bash
export CTFD_TOKEN="your_ctfd_token_here"
python ctfd_clone.py --url https://ctf.example.com --token-env CTFD_TOKEN --out ./exported_ctf
```

Hoặc truyền trực tiếp token:

```bash
python ctfd_clone.py --url https://ctf.example.com --token "your_ctfd_token_here" --out ./exported_ctf
```

Nếu CTFd có site password:

```bash
python ctfd_clone.py \
  --url https://ctf.example.com \
  --token-env CTFD_TOKEN \
  --site-password "site_password_here" \
  --out ./exported_ctf
```

## Các option hữu ích

```text
--dry-run          Xem cấu trúc sẽ clone, chưa tải file
--workers 4        Số luồng tải file song song
--timeout 20       Timeout mỗi request
--retries 3        Retry khi lỗi mạng/server tạm thời
--overwrite        Tải lại file nếu đã tồn tại
--clean            Xóa output folder trước khi clone
--verbose          Log chi tiết hơn
--auth-style       token, bearer hoặc raw
```

Ví dụ chạy ổn định hơn với server yếu:

```bash
python ctfd_clone.py --url https://ctf.example.com --token-env CTFD_TOKEN --workers 1 --retries 5 --timeout 30
```

## Chống crash và tối ưu

Tool có các cơ chế sau:

- Một challenge lỗi thì ghi `errors.log` rồi tiếp tục challenge khác.
- Retry khi gặp timeout, 429, 500, 502, 503, 504.
- Tải file dạng stream để không ngốn RAM.
- Tải vào file `.part` trước, xong mới rename sang tên thật.
- Skip file đã tồn tại nếu không dùng `--overwrite`.
- Tự xử lý trùng tên thư mục challenge và trùng tên file.
- Tự sanitize ký tự không hợp lệ trong tên folder/file, nhưng vẫn giữ title gốc trong `README.md`.
- Ghi `clone.log` và `errors.log` trong output folder.

## Lưu ý quyền truy cập

Tool này chỉ dùng cho CTFd token hợp lệ và chỉ tải những challenge/file mà token đó được phép truy cập. Nó không bypass quyền, không đoán endpoint ẩn, không khai thác lỗi xác thực.
