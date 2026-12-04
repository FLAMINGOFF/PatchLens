-- PLX fixture rows from the synthetic reduced-surface new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('1a01ce0e6c2bc360b0ae02a5a3a686de7dc8f25efbfbf64fb445f6d7131aba61', 'reduced-surface-new.so', 18960, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '7893f0226825a37d1ee085205dc9c4289db0b4ad', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'patchlens_case', 'dwarf', NULL, 21, 1, 7, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4725);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4725, 7, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (1, 1, 4708, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (1, 2, 4710, X'baeaffffff', 'MOV', 'EDX, 0xffffffea', 'mov rdx imm'),
  (1, 3, 4715, X'83e03f', 'AND', 'EAX, 0x3f', 'and eax 0x3f'),
  (1, 4, 4718, X'83ff07', 'CMP', 'EDI, 0x7', 'cmp edi 0x7'),
  (1, 5, 4721, X'0f44c2', 'CMOVZ', 'EAX, EDX', 'cmovz eax edx'),
  (1, 6, 4724, X'c3', 'RET', '', 'ret');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4710, 'const', '0xffffffea'),
  (1, 1, 4715, 'const', '0x3f'),
  (1, 1, 4718, 'const', '0x7');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"BOOL_NEGATE":1,"CBRANCH":1,"COPY":7,"INT_ADD":1,"INT_AND":5,"INT_EQUAL":4,"INT_LESS":1,"INT_SBORROW":1,"INT_SLESS":2,"INT_SUB":1,"INT_ZEXT":3,"LOAD":1,"POPCOUNT":2,"RETURN":1}');
