---
title: "Gimme Your Point — SharePoint RCE PCAP Writeup"
date: 2026-04-26T20:00:00+07:00
categories: ["CTF Writeups"]
tags: ["CTF", "Digital Forensics", "Network Forensics"]
description: "https://drive.google.com/file/d/1qrHSubIs37bTIi4Rh1ymbh0ce6OxZ874/view?usp=sharing Như des yêu cầu thì phân tích file pcap thôi - Check thử Conversations trước xem: dễ..."
---

![image](images/001-rkJqwLiTWl.webp)

https://drive.google.com/file/d/1qrHSubIs37bTIi4Rh1ymbh0ce6OxZ874/view?usp=sharing

Như des yêu cầu thì phân tích file pcap thôi
- Check thử Conversations trước xem:

![image](images/002-Hyk1yooabl.webp)
dễ dàng nhận thấy sự bất thường lớn tập trung vào cặp IP 30.243.67.128 và 30.243.67.129 
- dùng Display Filter lọc xem ``ip.addr==30.243.67.128 && ip.addr==30.243.67.129``
sau một hồi lướt qua thì thấy có những HTTP Sessions sau là thấy nên phân tích sau khi đã follow

![image](images/003-S1-VZso6bl.webp)

![image](images/004-r1XYWsjT-g.webp)
![image](images/005-Hk5TWso6bg.webp)

![image](images/006-r1y3zji6-l.webp)
Chi tiết nội dung của từng cái thì [ở đây](https://docs.google.com/document/d/1JmoAOQ1Magaf0p4DXX5K3hd6h7UHG94QohfyYdxr2Hk/edit?usp=sharing)

Để dễ nhìn hơn thì Export objects ra :+1: 

![image](images/007-ryYJSjs6bl.webp)

- Phần ``ToolPane.aspx`` tóm tắt qua thì kẻ tấn công đã gửi một gói tin có chứa mã khai thác lỗ hổng thực thi mã từ xa (RCE) nhắm vào SharePoint, nhưng cuộc tấn công tại thời điểm này đã thất bại. Máy chủ đã chặn đứng yêu cầu ngay từ lớp xác thực trước khi mã độc có cơ hội được thực thi.
- tiếp là phần ``raw-package`` thì nội dung bắt đầu là -----BEGIN CERTIFICATE----- và đằng sau nó là một chuỗi mã khá dài nhưng có vẻ ở cuối chưa hoàn thiện 
và thử decode Base64 ra để xem có gì không kết quả không thấy có dấu hiệu end lắm (tạm thời bỏ qua)

- tiếp tục phân tích phần upload xem và thấy qua được Kẻ tấn công gửi một tệp tin nén có tên {276BE9BD-1D09-4A19-827D-1D32D19C3D06}.zip và trong file zip đó chứa hai thành phần đáng chú ý:

-- ``chrome_health_result``: Có thể là dữ liệu trình duyệt bị đánh cắp.

-- ``chrome_service_result``: Các thông tin liên quan đến dịch vụ hệ thống.

Đoạn này mất 1 lúc ms bt cách xuất ra để xem 

![image](images/008-HJYMJ2sa-e.webp)
Và đương nhiên có kèm mất khẩu -_- 


- quay lại với nội dung của toolpane để ý là sau phần CompressedDataTable còn 1 đoạn mã nữa H4sIAA3aQGkAA9VY65Kb... 

![image](images/009-rkw66no6Ze.webp)

và sau khi ném lên gemini thì biết được là dữ liệu đã được nén bằng Gzip và mã hóa Base64 -> giải mã thôi

![image](images/010-H1tLVnop-e.webp)
Chú ý nội dung sau khi giải mã có 1 đoạn mã b64 ``bGVYQjFibU4wU1dOTVlqRkZSVVVBDQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0t``
decode thử 

![image](images/011-SkCWOnspZg.webp)
vậy là hoàn thiện được phần raw_package

Đoạn tiếp theo thì có nhờ gemini hdan để khôi phục lại mã độc gốc từ file ``raw_package`` (theo script dưới này)
```
import base64
import re

print("[*] Đọc raw_package...")
with open('raw_package', 'r') as f:
    raw_data = f.read().strip()

# 1. nối đoạn Base64 này vào cuối raw_package
ps_append = "bGVYQjFibU4wU1dOTVlqRkZSVVVBDQotLS0tLUVORCBDRVJUSUZJQ0FURS0tLS0t"
raw_data += "\n" + ps_append

# 2. Giải mã lớp 1 (Tương đương lệnh certutil đầu tiên)
l1_lines = [l for l in raw_data.splitlines() if "CERTIFICATE" not in l]
d1 = base64.b64decode("".join(l1_lines).encode()).decode(errors='ignore')

# 3. Giải mã lớp 2 (Tương đương lệnh certutil thứ hai)
l2_lines = [l for l in d1.splitlines() if "CERTIFICATE" not in l]
b64_clean = re.sub(r'[^A-Za-z0-9+/=]', '', "".join(l2_lines))

# Sửa lỗi thiếu Padding của Base64 do bị cắt xén
b64_clean += "=" * ((4 - len(b64_clean) % 4) % 4)
true_exe = base64.b64decode(b64_clean)

with open('true_malware.exe', 'wb') as f:
    f.write(true_exe)

print("khôi phục: true_malware.exe (Full Size)")

```

![image](images/012-SyHrjhoTbg.webp)
Giờ thử string qua file này xem ``strings -el true_malware.exe``:

![image](images/013-Sks5j2oaZx.webp)
bingo có được pass là ``sup3r_S3(ReT_p4$$w0``(Super Secret Password luôn)
Giờ giải nén file zip thôi

![image](images/014-H1Vb22i6bx.webp)
![image](images/015-BkHVhnsTZx.webp)
Flag: VCS{SH4R3_y0R_P$$wD}
