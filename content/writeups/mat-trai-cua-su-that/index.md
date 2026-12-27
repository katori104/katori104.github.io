---
title: "Mặt trái của sự thật — DNS Exfiltration Writeup"
date: 2026-05-15T20:00:00+07:00
categories: ["CTF Writeups"]
tags: ["CTF", "Digital Forensics", "Network Forensics"]
description: "Challenge cho một file capture mạng: challenge.pcapng Trong capture có nhiều traffic HTTP/HTTPS/DNS bình thường. Tuy nhiên khi soi DNS thì thấy một số truy vấn khá lạ...."
---

![image](images/001-ryrHYYm1fl.webp)
Challenge cho một file capture mạng:`challenge.pcapng`

![image](images/002-r11qFY7JGl.webp)
Trong capture có nhiều traffic HTTP/HTTPS/DNS bình thường. Tuy nhiên khi soi DNS thì thấy một số truy vấn khá lạ.
Dùng filter trong Wireshark:`dns`

Ta thấy nhiều DNS query từ máy:

`192.168.214.130` đến DNS server `192.168.214.128`

![image](images/003-B1eooFXkfl.webp)

Điểm đáng nghi là các domain dạng:

![image](images/004-S1fJnYQJMl.webp)
Các subdomain này nhìn giống dữ liệu được encode rồi nhét vào DNS query. Đây là dấu hiệu điển hình của DNS exfiltration.

Mỗi DNS query có dạng: `<encoded_chunk>.tiktok.com`
Vậy ta chỉ cần lấy phần trước .tiktok.com, sau đó nối lại theo đúng thứ tự xuất hiện trong PCAP.
Có thể trích xuất bằng tshark 
```
tshark -r challenge.pcapng \
  -Y 'dns.flags.response == 0 && dns.qry.name contains "tiktok.com"' \
  -T fields -e dns.qry.name \
| sed 's/\.tiktok\.com$//' \
| tr -d '\n' > encoded.txt
```

![image](images/005-Sk2sRYXkfl.webp)
sau khi giải mã được 1 đoạn văn bản          
> When the office finally fell quiet, long after everyone else had gone home, Mia stayed behind to finish boxing up the last of the things they were moving out of the old building. The air smelled of dust and dry paper; overhead, the flickering strip light hummed like it was as tired as she was.
> 
> Most of the shelves held nothing interesting—expired brochures, outdated manuals, folders labelled in a handwriting no one recognized anymore. On the very top shelf, though, shoved sideways between two binders, she found a thin, battered notebook with no label on the spine. Curious, she pulled it down and flipped it open.
> 
> There were sketches on the first pages, little maps of corridors and stairwells, circles around certain doors and desks. A few pages later, she found lists of strange tasks: “Ask the receptionist about the broken clock”, “Count the steps between the lobby and the terrace”. It felt less like office notes and more like someone’s private game hidden in plain sight.
> 
> Near the middle, a loose sheet of paper had been folded into quarters. The paper had gone soft with age along the creases. Mia unfolded it carefully and found a single line typed in the center, as if whoever wrote it had wanted it to feel oddly formal:
> 
> Alright, here's your secret key: KCSC{3z_pz_Dn5_3xfiltr4ti0n} ... But the journey isn't over yet, keep seeking and unveiling the secrets or some dogs are gonna pay the price. Just remember: You will need to use more than once, what you have found, may help you....
> 
> She stared at the words, half expecting someone to jump out and shout that she’d failed some mandatory security training. Instead, there was only the buzzing light and the muffled sound of traffic from the street below. Somewhere in the back of her mind, she remembered the company’s old rumor about an “office treasure hunt” that had started years ago and was never officially shut down—just forgotten as people left, were hired, moved on.
> 
> Mia folded the paper again and slipped it into her pocket. Maybe it was nothing, an old joke left behind by someone who’d been bored in too many meetings. Or maybe, she thought as she turned off the light and locked the door behind her, it was an invitation that had been waiting all this time for someone to pick it up and see where the trail really led.


Flag : KCSC{3z_pz_Dn5_3xfiltr4ti0n}
