-- PLX fixture rows from the synthetic permission-check old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('64d1ea160679fedf729ab772458e0433b114abcc8b7d8e964b05e5add2b3ddec', 'permission-check-old.so', 19000, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', 'e95f0469f9885c0a97fc14c681fc1ddaf554aa30', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'patchlens_case', 'dwarf', NULL, 11, 1, 4, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4715);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4715, 4, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (1, 1, 4708, X'83e707', 'AND', 'EDI, 0x7', 'and edi 0x7'),
  (1, 2, 4711, X'8d4713', 'LEA', 'EAX, [RDI + 0x13]', 'lea eax [ rdi + 0x13 ]'),
  (1, 3, 4714, X'c3', 'RET', '', 'ret');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4708, 'const', '0x7');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":2,"INT_ADD":2,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":1,"RETURN":1,"SUBPIECE":1}');
