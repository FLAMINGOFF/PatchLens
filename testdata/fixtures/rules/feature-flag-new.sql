-- PLX fixture rows from the synthetic feature-flag new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('664b3eadb0e6f5d50e4b30db7f79392d574d5c27d1392b41245d46b9373d4dd5', 'feature-flag-new.so', 19224, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '0fc833fe3596b9feda6f4af47a67d4973bc9d0ae', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4464, 'LegacyMode', 'dwarf', NULL, 6, 1, 3, 0),
  (2, 4480, 'Feature_1234__private_IsEnabled', 'dwarf', NULL, 6, 1, 3, 0),
  (3, 4496, 'EnabledMode', 'dwarf', NULL, 6, 1, 3, 0),
  (4, 4512, 'patchlens_case', 'dwarf', NULL, 13, 3, 5, 96);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4464, 4470),
  (2, 4480, 4486),
  (3, 4496, 4502),
  (4, 4512, 4523),
  (4, 4528, 4530);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4464, 4470, 3, 3),
  (2, 2, 4480, 4486, 3, 3),
  (3, 3, 4496, 4502, 3, 3),
  (4, 4, 4512, 4521, 3, 1),
  (5, 4, 4521, 4523, 1, 8),
  (6, 4, 4528, 4530, 1, 8);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4464, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (1, 1, 4466, X'83e007', 'AND', 'EAX, 0x7', 'and eax 0x7'),
  (1, 2, 4469, X'c3', 'RET', '', 'ret'),
  (2, 0, 4480, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (2, 1, 4482, X'83e001', 'AND', 'EAX, 0x1', 'and eax 0x1'),
  (2, 2, 4485, X'c3', 'RET', '', 'ret'),
  (3, 0, 4496, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (3, 1, 4498, X'83e00f', 'AND', 'EAX, 0xf', 'and eax 0xf'),
  (3, 2, 4501, X'c3', 'RET', '', 'ret'),
  (4, 0, 4512, X'e8dbffffff', 'CALL', '0x00101180', 'call fn:2'),
  (4, 1, 4517, X'85c0', 'TEST', 'EAX, EAX', 'test eax eax'),
  (4, 2, 4519, X'7507', 'JNZ', '0x001011b0', 'jnz bb:2'),
  (5, 0, 4521, X'ebc5', 'JMP', '0x00101170', 'jmp fn:1'),
  (6, 0, 4528, X'ebde', 'JMP', '0x00101190', 'jmp fn:3');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (4, 5, 'false', -1),
  (4, 6, 'true', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (4, 0, 4512, 2, NULL, 'direct'),
  (4, 1, 4521, 1, NULL, 'direct'),
  (4, 2, 4528, 3, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4466, 'const', '0x7'),
  (2, 2, 4482, 'const', '0x1'),
  (3, 3, 4498, 'const', '0xf');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":3,"INT_ADD":1,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":1,"RETURN":1}'),
  (2, 'pcode', '{"COPY":3,"INT_ADD":1,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":1,"RETURN":1}'),
  (3, 'pcode', '{"COPY":3,"INT_ADD":1,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":1,"RETURN":1}'),
  (4, 'pcode', '{"BOOL_NEGATE":1,"BRANCH":2,"CALL":1,"CBRANCH":1,"COPY":2,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_SUB":1,"POPCOUNT":1,"STORE":1}');

INSERT INTO tag (function_id, block_id, tag, detail) VALUES
  (2, NULL, 'feature_flag', 'symbol: feature_1234__private_isenabled'),
  (4, 4, 'feature_flag', 'call: feature_1234__private_isenabled');
