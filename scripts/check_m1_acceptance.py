"""Check the numerical thresholds in a manually recorded M1 review."""

import argparse
import io
import json
import sys
from collections.abc import Sequence
from decimal import Decimal, DecimalException
from pathlib import Path

_CASES = 10
_MEAN_F1 = Decimal("0.90")
_TOP_5 = 6
_COLD_SECONDS = Decimal(900)


def _number(value: object, field: str, row: str) -> Decimal:
    if not isinstance(value, Decimal) or not value.is_finite():
        raise ValueError(f"{row}.{field}: expected a finite number / 需要有限数值")
    return value


def _measure(path: Path) -> tuple[Decimal, int, Decimal]:
    data = json.loads(
        path.read_text(encoding="utf-8"),
        parse_int=Decimal,
        parse_float=Decimal,
        parse_constant=Decimal,
    )
    cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(cases, list) or len(cases) != _CASES:
        raise ValueError(f"expected exactly {_CASES} cases / 需要恰好 {_CASES} 条记录")

    seen: set[str] = set()
    total_f1 = Decimal(0)
    top_5 = 0
    max_cold = Decimal(0)
    for index, case in enumerate(cases, 1):
        row = f"case {index}"
        if not isinstance(case, dict):
            raise ValueError(f"{row}: expected an object / 需要 JSON 对象")
        case_id = case.get("case_id")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(
                f"{row}.case_id: expected a nonempty string / 需要非空字符串"
            )
        case_id = case_id.strip()
        if case_id in seen:
            raise ValueError(f"{row}: duplicate case_id / 重复用例编号 {case_id!r}")
        seen.add(case_id)
        f1 = _number(case.get("match_f1"), "match_f1", row)
        if not 0 <= f1 <= 1:
            raise ValueError(
                f"{row}.match_f1: expected a value from 0 to 1 / 需要 0 到 1 的数值"
            )
        hit = case.get("top_5")
        if not isinstance(hit, bool):
            raise ValueError(f"{row}.top_5: expected a boolean / 需要布尔值")
        cold = _number(case.get("cold_seconds"), "cold_seconds", row)
        if cold < 0:
            raise ValueError(
                f"{row}.cold_seconds: expected a nonnegative duration / 耗时不得为负"
            )
        total_f1 += f1
        top_5 += hit
        max_cold = max(max_cold, cold)
    return total_f1 / _CASES, top_5, max_cold


def _status(passed: bool) -> str:
    return "PASS / 达标" if passed else "FAIL / 未达标"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check recorded M1 metrics / 检查手工记录的 M1 指标"
    )
    parser.add_argument("metrics", type=Path, help="JSON metrics file / JSON 指标文件")
    args = parser.parse_args(argv)
    try:
        mean_f1, top_5, max_cold = _measure(args.metrics)
    except (OSError, ValueError, DecimalException, RecursionError) as error:
        print(f"Invalid metrics / 指标无效: {error}", file=sys.stderr)
        return 2

    f1_ok, top_5_ok, cold_ok = (
        mean_f1 >= _MEAN_F1,
        top_5 >= _TOP_5,
        max_cold <= _COLD_SECONDS,
    )
    print(f"Mean match F1 / 平均匹配 F1: {mean_f1} (>= {_MEAN_F1}) {_status(f1_ok)}")
    print(f"Top-5 hits / 前五命中: {top_5}/{_CASES} (>= {_TOP_5}) {_status(top_5_ok)}")
    print(
        f"Maximum cold comparison / 最长冷启动对比: {max_cold}s "
        f"(<= {_COLD_SECONDS}s) {_status(cold_ok)}"
    )
    passed = f1_ok and top_5_ok and cold_ok
    print(
        "Thresholds met / 达到数值门槛"
        if passed
        else "Thresholds missed / 未达到数值门槛"
    )
    return 0 if passed else 1


if __name__ == "__main__":
    # Redirected Windows streams may default to a legacy encoding.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(encoding="utf-8")
    raise SystemExit(main())
