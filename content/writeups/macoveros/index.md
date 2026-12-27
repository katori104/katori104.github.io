---
title: "macoveros — Ransomware PCAP Forensics Writeup"
date: 2026-09-03T20:00:00+07:00
categories: ["CTF Writeups"]
tags: ["CTF", "Digital Forensics", "Network Forensics"]
description: "Ban đầu khi loat file máy ảo vào thì ta có thể thấy một vấn đề: máy bị dính vòng lặp boot . Để xử lý thì ta có thể dùng auto-unlocker cần pass và trên màn hình đã có sẵn..."
---

![image](images/001-S122Z33Rbl.webp)

![image](images/002-SkiTWh2Rbg.webp)
Ban đầu khi loat file máy ảo vào thì ta có thể thấy một vấn đề: máy bị dính vòng lặp boot . Để xử lý thì ta có thể dùng [auto-unlocker](https://github.com/paolo-projects/auto-unlocker)

![image](images/003-rJeFymfkMx.webp)
cần pass và trên màn hình đã có sẵn rồi và Decode đoạn trên ra thì sẽ có mật khẩu ``KcScx1337``

![image](images/004-HkRbQzwuGe.webp)
khi đăng nhập vào thì có rất nhiều file mã hóa .enc Tuy nhiên thì duy nhất có 1 file pcap vẫn còn đọc được và có lẽ đây là manh mối duy nhất để phân tích.
Mở file Wireshark và xem xét, nhận thấy các gói TCP khả nghi:

![image](images/005-BJL7mMv_zl.webp)
Follow Stream thì ta thấy rõ ràng đây có thể là các request thực hiện yêu cầu mã hoá các file: 

![image](images/006-Sy_EmMDdfx.webp)


Thấy được các tham số ``victim_id``, ``machine_info``, các thông tin liên quan,…Sau đó là tên các file trong máy (cả tên trước và sau mã hoá, cùng đường dẫn), đặc biệt kèm đó là cả aes_key.
Ngoài ra còn có một request HTTPS được gửi về ``14.225.220.66:5026``, có vẻ như là địa chỉ máy của attacker nhằm report về trạng thái mã hoá.
Flow có thể là như sau: Khi mã độc thực thi, nó thực hiện quét tất cả các file, mã hoá dạng .enc với tên ngẫu nhiên. Sau khi hoàn thành mã hoá thì gửi report về địa chỉ ``14.225.220.66:5026``.
Để ý một chút thì có vẻ là file thực thi là một file python, vậy khả năng cao là một mal được viết bằng python. 

![image](images/007-Hkd8QGvdze.webp)
Tìm trong report thì ta tìm được duy nhất file a.py này: 

![image](images/008-Sk4wXMvdGl.webp)
Có vẻ như là bản thân file mal cũng đã mã hoá nó thành ``kplhwold2424.enc`` 
kiểm tra lịch sử command, có vẻ như trò chơi mà đề bài đề cập chính là trò chơi này, cũng chính là malware mà ta đề cập: 

![image](images/009-HJDdmzPdGx.webp)

Kiểm tra thử safari thì có link tải về 

![image](images/010-SkLt7fDOfl.webp)
Được 1 file bin đoàn này thì kbt giải nên cho gpt đọc và đưa ra được 2 file ``report.txt`` và ``Something.bin``

![image](images/011-rkGiQfvOGe.webp)
![image](images/012-H18CmMwOMg.webp)
nhưng cần có 2 file .enc tương ứng chứ chỉ file malware .bin thì chưa đủ ciphertext để giải mã. Và sau 1 hồi mò ra được  2 file .enc thì dùng script(gpt gen) để giải mã ra

![image](images/013-Bkje4GwuGe.webp)


```
from Crypto.Cipher import AES, ARC4
import os

def decrypt_file(encrypted_data, original_name, birthtime_int, original_size):
    mask = original_name.encode()
    stream = (mask * ((len(encrypted_data) // len(mask)) + 1))[:len(encrypted_data)]
    data = bytes(a ^ b for a, b in zip(encrypted_data, stream))

    key = birthtime_int.to_bytes(8, "little").ljust(16, b"\x00")
    cipher = AES.new(key, AES.MODE_CBC, iv=b"\x00" * 16)
    data = cipher.decrypt(data)

    data = data[:original_size]

    rot = 47
    cycles = 36
    for _ in range(cycles):
        data = data[-rot:] + data[:-rot]

    data = ARC4.new(b"KCSC").encrypt(data)

    k2 = b"x" * 36
    stream_l1 = (k2 * ((len(data) // len(k2)) + 1))[:len(data)]
    data = bytes(a ^ b for a, b in zip(data, stream_l1))

    return data


targets = [
    {
        "enc_file": os.path.expanduser("~/Documents/ylwhdpcf8348.enc"),
        "orig_name": "Report.txt",
        "birthtime": 1762945782,
        "orig_size": 28,
        "out_file": "Report.txt"
    },
    {
        "enc_file": os.path.expanduser("~/Downloads/sieqsocb1122.enc"),
        "orig_name": "Something.bin",
        "birthtime": 1762946368,
        "orig_size": 482,
        "out_file": "Something.bin"
    }
]

for t in targets:
    print(f"[+] Decrypting {t['enc_file']} -> {t['out_file']}")

    with open(t["enc_file"], "rb") as f:
        encrypted_content = f.read()

    result = decrypt_file(
        encrypted_content,
        t["orig_name"],
        t["birthtime"],
        t["orig_size"]
    )

    with open(t["out_file"], "wb") as f:
        f.write(result)

    print(f"[+] Saved: {t['out_file']}")
```

Mở report.txt thì bên trong có 1 mảnh flag ``4n6_1nv3stigat0r_dOesn’7_``
Còn file Something.bin thì có 

![image](images/014-rJm_Vzv_fe.webp)
Giải mã ra được ``lik3_7his_huh!?:C}``

Flag gồm 3 mảnh, vì thế còn 1 mảnh nữa. Do malware đã đổi hết các file bao gồm cả png thành tên ngẫu nhiên .enc. nên phải đi giải mã và sau khi giải được 1 file với mã QR 

![image](images/015-H1htEGv_Gg.webp)
Text trong QR chính là ``KCSC{w1ndOw5_d1git4l_.``
Ghép lại ta có flag hoàn chỉnh: ``KCSC{w1ndOw5_d1git4l_4n6_1nv3stigat0r_dOesn’7_lik3_7his_huh!?:C}``
