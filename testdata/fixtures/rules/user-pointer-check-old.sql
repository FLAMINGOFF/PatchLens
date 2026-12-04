-- PLX fixture rows from the synthetic user-pointer-check old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('406931017f81cb0dcc775cd5109f41e906e605b4b5df616e6ffa5491034f745b', 'user-pointer-check-old.so', 19104, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', 'c6b95a49a6006c65526f486a8a20d01bc40d4f36', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'patchlens_case', 'dwarf', NULL, 12, 1, 5, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4716);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4716, 5, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (1, 1, 4708, X'f7df', 'NEG', 'EDI', 'neg edi'),
  (1, 2, 4710, X'19c0', 'SBB', 'EAX, EAX', 'sbb eax eax'),
  (1, 3, 4712, X'83e007', 'AND', 'EAX, 0x7', 'and eax 0x7'),
  (1, 4, 4715, X'c3', 'RET', '', 'ret');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4712, 'const', '0x7');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"BOOL_OR":1,"BOOL_XOR":1,"COPY":2,"INT_2COMP":1,"INT_ADD":1,"INT_AND":7,"INT_EQUAL":6,"INT_LESS":2,"INT_NOTEQUAL":1,"INT_SBORROW":3,"INT_SLESS":3,"INT_SUB":2,"INT_ZEXT":4,"LOAD":1,"POPCOUNT":3,"RETURN":1}');
