# MSRC CVRF 3.0 replay data

These responses follow the JSON shape that `https://api.msrc.microsoft.com/cvrf/v3.0/updates('<CVE>')` and `/cvrf/<month>` return. They were written by hand from that shape because the development container cannot reach the MSRC API. The document keeps one real CVE (CVE-2025-29824, fixed by KB5055523 on Windows 11 24H2) and adds a made-up second entry. Product IDs are placeholders.

`tests/test_fetch_windows.py -m network` downloads the real responses. Replace these files with a trimmed recording when it is run.

本目录的响应按 MSRC CVRF 3.0 API 的 JSON 结构手写，因为开发容器无法访问 MSRC。其中 CVE-2025-29824 的标题、影响类型、CWE 与 KB 为真实信息，第二条为虚构，产品 ID 为占位值。运行带 `-m network` 的测试会拉取真实响应，届时可用裁剪后的录制结果替换这些文件。
