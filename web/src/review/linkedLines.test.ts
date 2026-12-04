import { expect, test } from "vitest";
import {
  instructionLines,
  instructionText,
  pseudocodeLines,
} from "./linkedLines";
import type { CfgBlock } from "../cfg/graph";

const block = (id: string, start_rva: number, end_rva: number): CfgBlock => ({
  id,
  start_rva,
  end_rva,
  n_insns: 1,
  flags: 0,
});

test("links complete instruction rows by exact decimal block ID", () => {
  const rows = [
    { block: "-9223372036854775808", rva: 8, text: "MOV X0, #1\r\n; line" },
    { block: "-9223372036854775807", rva: 12, text: "RET" },
    { block: "0", rva: 16, text: "RET" },
  ];
  expect(instructionText(rows)).toBe(
    "0x8  MOV X0, #1 ; line\n0xc  RET\n0x10  RET",
  );
  expect(
    instructionLines(rows, [block(rows[0].block, 8, 12), block("0", 16, 20)]),
  ).toEqual([1, 3]);
  expect(instructionLines(rows, [])).toEqual([]);
});

test("uses each exact pseudocode span without filling address gaps or crossing the block end", () => {
  const spans = [
    { line: 1, min_rva: 100, max_rva: 103 },
    { line: 1, min_rva: 120, max_rva: 125 },
    { line: 6, min_rva: 105, max_rva: 108 },
    { line: 6, min_rva: 109, max_rva: 110 },
    { line: 3, min_rva: 111, max_rva: 112 },
    { line: 5, min_rva: 106, max_rva: 109 },
  ];
  expect(pseudocodeLines(spans, [block("2", 108, 111)])).toEqual([5, 6]);
  expect(pseudocodeLines(spans, [block("1", 104, 105)])).toEqual([]);
  expect(pseudocodeLines(spans, [block("3", 123, 126)])).toEqual([1]);
});
