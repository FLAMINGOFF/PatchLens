-- PLX fixture rows from the synthetic memory-initialization old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('5e93aab42134d8318d6034d0a82bcd1220ade2d440a868587b5c863111741c8a', 'memory-initialization-old.so', 19144, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '682da64edce5dd27534db6e7f6b7ef28cadf9684', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'patchlens_case', 'dwarf', NULL, 21, 1, 5, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4725);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4725, 5, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (1, 1, 4708, X'83e703', 'AND', 'EDI, 0x3', 'and edi 0x3'),
  (1, 2, 4711, X'c74424fc01020304', 'MOV', 'dword ptr [RSP + -0x4], 0x4030201', 'mov var0 imm'),
  (1, 3, 4719, X'0fb6443cfc', 'MOVZX', 'EAX, byte ptr [RSP + RDI*0x1 + -0x4]', 'movzx eax byteptr[ rsp + rdi * 0x1 + -0x4 ]'),
  (1, 4, 4724, X'c3', 'RET', '', 'ret');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4708, 'const', '0x3'),
  (1, 1, 4711, 'const', '0x4030201');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":3,"INT_ADD":4,"INT_AND":3,"INT_EQUAL":2,"INT_MULT":1,"INT_SLESS":1,"INT_ZEXT":3,"LOAD":2,"POPCOUNT":1,"RETURN":1,"STORE":1}');
