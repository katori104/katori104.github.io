---
title: "OSINT Noel — KCSC Writeup"
date: 2026-12-26T21:15:00+07:00
categories: ["CTF Writeups"]
tags: ["OSINT", "CTF"]
cover: "images/posts_cover/osint-noel-kcsc.webp"
banner: "images/posts_cover/osint-noel-kcsc.webp"
description: "Lời giải chi tiết thử thách OSINT Noel của KCSC — lần theo dấu vết từ ảnh đề bài, Truth Social, YouTube, Geohash / OpenStreetMap Notes, Pastebin đến chuỗi Unicode Tag tàng hình."
---

## Đề bài

**[𝐎𝐒𝐈𝐍𝐓 𝐍𝐎𝐄𝐋]**

🔔🔔 Trời chiều nhật nguyệt sắp chuyển giao, linh khí đất trời dao động và chúng ta có Đề bài:

> Bức thư cuối cùng gửi từ Hà Nội được người ta đồn rằng: *"Là Kase à, kẻ đó thực sự không dễ xơi, hắn là đứa con của mưu mẹo"* — Một nhân vật mới đã đánh cắp chiếc Chuông lâu đời Nhà thờ Lớn, có vẻ đó hẳn là một con chồn đầy tinh ranh và toan tính.
>
> ✉ Trong bức thư là các dòng chữ đỏ máu cùng với vết lăn dài của whisky được đánh máy thô sơ, rỉ sét, kẹt cứng hàng phím giữa:
> *"Kẻ nào muốn che giấu tung tích hoàn hảo nhất sẽ không chui xuống hầm tối, mà sẽ đứng giữa ngay đám đông. Muốn tìm ta, đừng là người, hãy là chính ta. 𝓦𝓱𝓮𝓻𝓮 𝓽𝓱𝓮 𝓽𝓻𝓾𝓽𝓱 𝓵𝔂𝓲𝓷𝓰, 𝓲𝓽’𝓼 𝓽𝓱𝓮 𝓹𝓵𝓪𝓬𝓮 𝔂𝓸𝓾 𝓬𝓪𝓷 𝓯𝓲𝓷𝓭 𝓲𝓽!!"*
>
> Tất cả đều chứa đựng trong một lá thư đầy u ám.

![Ảnh đề bài OSINT Noel KCSC](images/01-challenge.webp)

---

## Manh mối đầu tiên & Truth Social

Manh mối đầu tiên nằm ngay trong ảnh đề bài: bên cạnh dòng chữ đỏ `"Where the truth lying, it's the place you can find it!!!"` có dòng `@kurovn06`.

Với gợi ý *"Where the truth lying, it's the place you can find it!!"*, ta kiểm tra trên **Truth Social**: [https://truthsocial.com/@kurovn06](https://truthsocial.com/@kurovn06).

![Truth Social profile @kurovn06](images/02-SyOp3FI-mx.webp)

Check trang thì chưa thấy gì nổi bật nên click thử vào avatar:

![Avatar ẩn chứa @kasesocute](images/03-ry6YIhIWQe.webp)

Soi kỹ một lúc mới thấy dòng chữ ẩn `@kasesocute`.

---

## Lần theo tài khoản `@kasesocute` (YouTube)

Từ từ khóa `@kasesocute`, tìm kiếm trên các nền tảng mạng xã hội ra được 1 kênh YouTube và 1 tài khoản Instagram:

![Kết quả tìm kiếm @kasesocute](images/04-Hk5JP3LW7e.webp)

Kiểm tra YouTube trước thì thấy có 1 video:

![Video trên kênh YouTube](images/05-Hy5ZD38WXl.webp)

Xem phần mô tả (description) của video:

![Mô tả video chứa part flag](images/06-Skafv2UZml.webp)

Thu được part: `_Ka5e_w1she5_y0u`

Kiểm tra tiếp tab **Cộng đồng (Community)** của kênh YouTube sẽ tìm thêm được part mở đầu `KCSC{0ur_l0v3ly`:

![Tab cộng đồng chứa part đầu của flag](images/07-rJFIwhIWQl.webp)

---

## Giải mã Geohash & OpenStreetMap Notes

Tiếp theo là gợi ý:

> `Do you know this place "w7epr7qy". I wanna send to this geolocation but hashing my credential is tough then i gave up:(((( However, my Russian friend left some note around there. Can you guys find it?`

Từ các từ khóa `"w7epr7qy"` + `"geolocation"` + `"hashing"` → đây là mã **Geohash**. Viết đoạn Python nhỏ để giải mã tọa độ:

```python
base32 = '0123456789bcdefghjkmnpqrstuvwxyz'
bits = ''.join(f'{base32.index(c):05b}' for c in 'w7epr7qy')

def dec(b, lo, hi):
    for bit in b:
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if bit == '1' else (lo, mid)
    return (lo + hi) / 2

print(dec(bits[1::2], -90, 90), dec(bits[0::2], -180, 180))
# -> 20.980883, 105.796795 (Học viện Kỹ thuật Mật mã - KMA)
```

Kiểm tra **OpenStreetMap Notes** xung quanh tọa độ `20.980883, 105.796795` (kể cả các note đã bị mod đóng với `closed=60` qua API `https://api.openstreetmap.org/api/0.6/notes.json?bbox=105.77,20.96,105.82,21.00&closed=60`):

Tìm thấy **Note #5686842** ([openstreetmap.org/note/5686842](https://www.openstreetmap.org/note/5686842), tọa độ `20.9808957, 105.7967847` ngay tại KMA):

![OpenStreetMap Note #5686842](images/08-B1t-th8Wml.webp)

Thu được part: `4_h4ppy_n3w_y34r_`

![Part cuối cùng từ OpenStreetMap Note](images/09-rJmRw2Ub7l.webp)

Và lấy được luôn part cuối: `_0n_1ts_w4y_t0_y0u}`

---

## Pastebin & Instagram

Trong phần mô tả của kênh YouTube vẫn còn một đoạn mã `PRvsRasM` — ghép thử với link Pastebin: [https://pastebin.com/PRvsRasM](https://pastebin.com/PRvsRasM).

![Pastebin yêu cầu mật khẩu](images/10-SJYGdn8bQx.webp)

Nhập mật khẩu quen thuộc `KCSC` là mở được:

![Nội dung Pastebin sau khi giải khóa](images/11-HyEPd3IbXx.webp)

Thu thêm part: `_th3_b3st_g1ft_1s`

Tiếp tục kiểm tra bên Instagram:

![Tài khoản Instagram](images/12-rJuFdhUZXg.webp)

---

## Giải mã chuỗi Unicode Tag ẩn trên Truth Social

Quay lại trang **Truth Social**, vẫn còn 1 bài post:

![Bài post trên Truth Social chứa ký tự ẩn](images/13-SJiSFn8ZXx.webp)

Phía sau dấu `:` có giấu một chuỗi **Unicode Tag tàng hình** (`U+E0001` – `U+E007F`) không hiển thị trên giao diện thông thường. Mở **F12 → Console** ngay trên trang Truth Social và giải mã bằng cách lấy các code point nằm trong dải `0xE0020..0xE007E` rồi trừ đi `0xE0000`:

Thu được part còn thiếu: `_4_m3rry_chr1stm4s_4nd`

---

## Full Flag

Ghép toàn bộ các phần lại theo đúng thứ tự:

```text
KCSC{0ur_l0v3ly_Ka5e_w1she5_y0u_4_m3rry_chr1stm4s_4nd_4_h4ppy_n3w_y34r_th3_b3st_g1ft_1s_0n_1ts_w4y_t0_y0u}
```
