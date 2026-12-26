---
title: "[Sample] CTF Writeup Template"
date: 2026-12-25T16:30:00+07:00
categories: ["CTF Writeups"]
tags: ["Digital Forensics", "CTF"]
cover: "images/covers/07-spiderman-2099-portal.webp"
banner: "images/covers/07-spiderman-2099-portal.webp"
description: "Bài viết mẫu minh họa bố cục cho mục CTF Writeups. Hãy xóa file này khi bạn đưa các bài writeup từ HackMD/Notion vào content/writeups/."
---

## Challenge Overview

- **Event**: Example CTF 2026
- **Category**: Digital Forensics
- **Flag**: `FLAG{spider_verse_multiverse_ready}`

## Analysis Steps

```bash
file challenge.raw
strings challenge.raw | grep -i "FLAG{"
```
