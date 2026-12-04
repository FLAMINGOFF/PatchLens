-- PLX fixture rows from the synthetic permission-check new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('9f16950233d5266df75e0eb8026bc014908f04b2f4140d9475fae8fdb7743579', 'permission-check-new.so', 19224, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', 'e51dea1509dbcf6a2bc9927100e6c64e46ba25b5', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'SeAccessCheck', 'dwarf', NULL, 6, 1, 3, 0),
  (2, 4720, 'patchlens_case', 'dwarf', NULL, 26, 1, 8, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4710),
  (2, 4720, 4746);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4710, 3, 3),
  (2, 2, 4720, 4746, 8, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (1, 1, 4706, X'83e001', 'AND', 'EAX, 0x1', 'and eax 0x1'),
  (1, 2, 4709, X'c3', 'RET', '', 'ret'),
  (2, 0, 4720, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (2, 1, 4724, X'e8e7ffffff', 'CALL', '0x00101260', 'call fn:1'),
  (2, 2, 4729, X'83e707', 'AND', 'EDI, 0x7', 'and edi 0x7'),
  (2, 3, 4732, X'83c713', 'ADD', 'EDI, 0x13', 'add edi 0x13'),
  (2, 4, 4735, X'85c0', 'TEST', 'EAX, EAX', 'test eax eax'),
  (2, 5, 4737, X'b8f3ffffff', 'MOV', 'EAX, 0xfffffff3', 'mov rax imm'),
  (2, 6, 4742, X'0f45c7', 'CMOVNZ', 'EAX, EDI', 'cmovnz eax edi'),
  (2, 7, 4745, X'c3', 'RET', '', 'ret');

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4724, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4706, 'const', '0x1'),
  (2, 2, 4729, 'const', '0x7'),
  (2, 2, 4732, 'const', '0x13'),
  (2, 2, 4737, 'const', '0xfffffff3');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":3,"INT_ADD":1,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":1,"RETURN":1}'),
  (2, 'pcode', '{"BOOL_NEGATE":2,"CALL":1,"CBRANCH":1,"COPY":7,"INT_ADD":2,"INT_AND":8,"INT_CARRY":1,"INT_EQUAL":6,"INT_SCARRY":1,"INT_SLESS":3,"INT_SUB":1,"INT_ZEXT":3,"LOAD":1,"POPCOUNT":3,"RETURN":1,"STORE":1}');
