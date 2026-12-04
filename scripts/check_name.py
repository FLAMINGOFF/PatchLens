"""Print the offline checklist for the manual PatchLens name review."""

import sys

SOURCES = (
    ("PyPI", "https://pypi.org/project/patchlens/"),
    ("npm", "https://www.npmjs.com/package/patchlens"),
    ("crates.io", "https://crates.io/crates/patchlens"),
    ("WIPO Global Brand Database", "https://branddb.wipo.int/"),
    ("USPTO Trademark Search", "https://tmsearch.uspto.gov/"),
    ("EUIPO TMview", "https://www.tmdn.org/tmview/#/tmview"),
    (
        "CNIPA Trademark Search / 中国国家知识产权局商标网上查询",
        "https://sbj.cnipa.gov.cn/sbj/sbcx/",
    ),
)


def render_checklist() -> str:
    lines = [
        "# PatchLens name review / PatchLens 名称查重",
        "",
        "Look up the package name `patchlens` in each registry.",
        "Search the trademark databases for `PatchLens`, `Patch Lens`, and similar spellings.",
        "在各软件包注册表查询 `patchlens`，在商标数据库查询 `PatchLens`、`Patch Lens` 和近似拼写。",
        "",
        "| Channel / 渠道 | Official source / 官方来源 | Date / 日期 | Findings / 查询结果 |",
        "| --- | --- | --- | --- |",
    ]
    lines.extend(f"| {name} | [Open / 打开]({url}) | | |" for name, url in SOURCES)
    lines.extend(["", "Record the decision / 记录决定（采用或改名）", ""])
    return "\n".join(lines)


if __name__ == "__main__":
    sys.stdout.buffer.write(render_checklist().encode("utf-8"))
