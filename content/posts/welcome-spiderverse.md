---
title: "[Theme Preview] Spider-Verse Layout & Cover Test"
date: 2026-12-25T10:00:00+07:00
categories: ["Theme Preview"]
tags: ["Spider-Verse", "Hugo", "Reimu"]
cover: "images/covers/01-spider-punk-collage.webp"
banner: "images/covers/01-spider-punk-collage.webp"
description: "Bài viết mẫu kiểm tra bố cục thẻ bài cắt chéo, mục lục TOC, khối code và màu sắc Spider-Verse. Xóa file này khi bạn bắt đầu đăng bài thật."
---

## Giới thiệu khung theme

Bài viết này chỉ dùng để kiểm tra hiển thị giao diện **Spider-Verse** trên nền `hugo-theme-reimu`:

- Đường cắt chéo ảnh bìa (`post-cover`) ngoài trang chủ.
- Khung mục lục **Contents (TOC)** dính ở sidebar khi đọc bài.
- Tông màu neon `#ff2a6d` / `#05d9e8` / `#ffe600` và nền chấm halftone.

## Kiểm tra khối mã nguồn

```python
def open_portal(earth: str = "Earth-1610") -> str:
    return f"Welcome to {earth} — Spider-Verse Blog Ready!"

print(open_portal())
```

## Đổi nhanh ảnh bìa & avatar

Mở `config/_default/params.yml` để đổi:
- `banner`: chọn bất kỳ ảnh nào trong `static/images/covers/`.
- `avatar`: chọn `avatar.webp`, `avatar-gwen.webp` hoặc `avatar-miles.webp`.
