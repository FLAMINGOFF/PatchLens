-- PLX fixture rows from the synthetic path-validation old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('1a69aa6430f5f61e5ff90fef6ebbfca057fb08c8326fd3f3dbd00079943fb39d', 'path-validation-old.so', 19032, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '49908cc283cf43085eb74084487bbc3f062a5f20', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'patchlens_case', 'dwarf', NULL, 16, 1, 6, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4720);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4720, 6, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (1, 1, 4708, X'83ff01', 'CMP', 'EDI, 0x1', 'cmp edi 0x1'),
  (1, 2, 4711, X'19c0', 'SBB', 'EAX, EAX', 'sbb eax eax'),
  (1, 3, 4713, X'83e0c2', 'AND', 'EAX, 0xffffffc2', 'and eax imm'),
  (1, 4, 4716, X'83c06c', 'ADD', 'EAX, 0x6c', 'add eax 0x6c'),
  (1, 5, 4719, X'c3', 'RET', '', 'ret');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4708, 'const', '0x1'),
  (1, 1, 4713, 'const', '0xffffffc2'),
  (1, 1, 4716, 'const', '0x6c');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"BOOL_OR":1,"BOOL_XOR":1,"COPY":3,"INT_ADD":2,"INT_AND":9,"INT_CARRY":1,"INT_EQUAL":8,"INT_LESS":3,"INT_SBORROW":3,"INT_SCARRY":1,"INT_SLESS":4,"INT_SUB":3,"INT_ZEXT":4,"LOAD":1,"POPCOUNT":4,"RETURN":1}');
