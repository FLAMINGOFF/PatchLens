# Firmware unpacking fixtures

`fw-v1.bin` and `fw-v2.bin` are made by `build.py` with mksquashfs from squashfs-tools 4.6.1: `python3 -I testdata/firmware/build.py testdata/firmware`. Each image is a short vendor header followed by a SquashFS 4 file system. The headers are 0x400 and 0x800 bytes long, so the file system starts at a different offset in each version. Between the versions, `bin/httpd` and `etc/version` change, `bin/updated` is added and `lib/libold.so` is removed. The ELF files hold only headers and metadata sections, with no executable code. The build is reproducible: the same squashfs-tools version gives the same bytes.

`fw-v1.bin` 和 `fw-v2.bin` 由 `build.py` 调用 squashfs-tools 4.6.1 的 mksquashfs 生成：`python3 -I testdata/firmware/build.py testdata/firmware`。每个镜像是一段厂商头加一个 SquashFS 4 文件系统，头长分别为 0x400 和 0x800 字节，因此文件系统在两版中的偏移不同。两版之间 `bin/httpd` 和 `etc/version` 有修改，新增 `bin/updated`，删除 `lib/libold.so`。其中的 ELF 文件只有文件头和元数据节，没有可执行代码。生成过程可复现，同一版本的 squashfs-tools 得到相同的字节。
