-- PLX fixture rows from the synthetic reduced-surface old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('61f551bd04d193bd752be86264995b5aca64bfc02ecbf4a3b5954ce48308ebc7', 'reduced-surface-old.so', 19296, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '1162723559db6953dfa3c81faded86acc8e53faf', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'LegacyAction', 'dwarf', NULL, 16, 1, 4, 0),
  (2, 4720, 'patchlens_case', 'dwarf', NULL, 17, 3, 7, 96);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4720),
  (2, 4720, 4735),
  (2, 4736, 4738);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4720, 4, 3),
  (2, 2, 4720, 4729, 3, 1),
  (3, 2, 4729, 4735, 3, 2),
  (4, 2, 4736, 4738, 1, 8);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'c74424fc07000000', 'MOV', 'dword ptr [RSP + -0x4], 0x7', 'mov var0 0x7'),
  (1, 1, 4712, X'8b4424fc', 'MOV', 'EAX, dword ptr [RSP + -0x4]', 'mov eax var0'),
  (1, 2, 4716, X'83c001', 'ADD', 'EAX, 0x1', 'add eax 0x1'),
  (1, 3, 4719, X'c3', 'RET', '', 'ret'),
  (2, 0, 4720, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (2, 1, 4724, X'83ff07', 'CMP', 'EDI, 0x7', 'cmp edi 0x7'),
  (2, 2, 4727, X'7407', 'JZ', '0x00101280', 'jz bb:2'),
  (3, 0, 4729, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (3, 1, 4731, X'83e03f', 'AND', 'EAX, 0x3f', 'and eax 0x3f'),
  (3, 2, 4734, X'c3', 'RET', '', 'ret'),
  (4, 0, 4736, X'ebde', 'JMP', '0x00101260', 'jmp fn:1');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (2, 3, 'false', -1),
  (2, 4, 'true', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4736, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4704, 'const', '0x7'),
  (1, 1, 4716, 'const', '0x1'),
  (2, 2, 4724, 'const', '0x7'),
  (2, 3, 4731, 'const', '0x3f');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":2,"INT_ADD":4,"INT_AND":2,"INT_CARRY":1,"INT_EQUAL":2,"INT_SCARRY":1,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":2,"POPCOUNT":1,"RETURN":1,"STORE":1}'),
  (2, 'pcode', '{"BRANCH":1,"CBRANCH":1,"COPY":4,"INT_ADD":1,"INT_AND":5,"INT_EQUAL":4,"INT_LESS":1,"INT_SBORROW":1,"INT_SLESS":2,"INT_SUB":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":2,"RETURN":1}');
