---
title: "PlumPlum — SQLite Forensics Writeup"
date: 2026-05-13T20:00:00+07:00
categories: ["CTF Writeups"]
tags: ["CTF", "Digital Forensics"]
description: "Challenge cung cấp một file: plum.sqlite Tên file này khá quen thuộc vì plum.sqlite thường là database của Windows Sticky Notes. Vì vậy hướng đầu tiên là kiểm tra xem..."
---

![image](images/001-H1OzmGGyMl.webp)
Challenge cung cấp một file: plum.sqlite 
Tên file này khá quen thuộc vì plum.sqlite thường là database của Windows Sticky Notes. Vì vậy hướng đầu tiên là kiểm tra xem trong các note có gì

![image](images/002-S1_CVzM1fx.webp)
Không thấy có gì bất thường 

Vì SQLite có thể vẫn còn dữ liệu cũ trong các page chưa bị ghi đè, ta dùng strings để kiểm tra toàn bộ file:

![image](images/003-Skh6rMf1fe.webp)
có dấu hiệu cần chú ý : `backup_shard_20240301.dat`

Điều này cho thấy trong database từng có một note hoặc attachment liên quan đến file backup này, nhưng có khả năng đã bị xóa khỏi bảng chính.

Do SQLite khi xóa record không nhất thiết xóa sạch dữ liệu khỏi file vật lý. Dữ liệu cũ vẫn có thể nằm trong:
freelist pages
unallocated space
raw database pages

dùng strings với offset:``strings -a -td plum.sqlite | grep -i "backup_shard"``

![image](images/004-ByZI8GMkze.webp)


Ở đây ta thấy:
```
{71da4b2e-128e-42b4-91c1-c8d548785c78}
{342d3b29-5390-4e32-8310-d070f92191f5}
backup_shard_20240301.dat
application/octet-stream
```
Hai ID này không xuất hiện trong table hiện tại, nên khả năng cao đây là dữ liệu của một note/attachment đã bị xóa.

![image](images/005-SJZt9MfkGx.webp)

Sau ID này có một đoạn dữ liệu nhìn rất rác. Quan sát raw bytes thấy nhiều byte 0xCC lặp lại, nên thử XOR từng byte với 0xCC.

```
data = open("plum.sqlite", "rb").read()

id2 = b"{342d3b29-5390-4e32-8310-d070f92191f5}"
pos = data.find(id2)

print("id2 at:", pos)

start = pos + len(id2)
raw = data[start:start+500]

text_bytes = bytes([b ^ 0xCC for b in raw if b != 0xCC])
decoded = text_bytes.decode("utf-8", errors="replace")

print(decoded)
```

![image](images/006-r1hpYMf1fe.webp)
Ta lấy được token:``Sk-Qn7V-mZ8k-LpR9-xNfT-YwE4-2024-prod-vault-key-master-offline-v2``

Dùng script sau để lấy dữ liệu sau marker và XOR với token vừa tìm được:

```
data = open("plum.sqlite", "rb").read()

marker = b"application/octet-stream"
pos = data.find(marker)

print("marker at:", pos)

enc_start = pos + len(marker)
enc = data[enc_start:]

token = b"Sk-Qn7V-mZ8k-LpR9-xNfT-YwE4-2024-prod-vault-key-master-offline-v2"

out = bytes([
    b ^ token[i % len(token)]
    for i, b in enumerate(enc)
])

png_header = b"\x89PNG\r\n\x1a\n"
png_pos = out.find(png_header)

print("PNG at:", png_pos)

if png_pos != -1:
    open("decrypted_backup_shard.png", "wb").write(out[png_pos:])
    print("saved decrypted_backup_shard.png")
```

![image](images/007-BJJGqGfyMx.webp)
 được 1 file png mở xem
 

![image](images/008-HkCXcMzyzx.webp)
Flag: KCSC{st1cky_n0t3s_n3v3r_f0rg3t} 
Challenge này dựa trên đặc điểm của SQLite: dữ liệu đã bị xóa vẫn có thể còn nằm trong raw database page nếu chưa bị overwrite.

Ta không tìm thấy flag trong các table hiện tại, nhưng khi kiểm tra raw bytes của plum.sqlite, ta thấy dấu vết của một deleted note/attachment. Note bị obfuscate bằng XOR 0xCC, sau khi giải mã lấy được token. Token này được dùng để XOR decrypt attachment backup_shard_20240301.dat, từ đó recover được file PNG chứa flag.
