-- PLX fixture rows from the synthetic reference-count new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('a7694b4321fd3c59dcb65b026e4d8c7ddc9d478fd88c7fae0c8b35d19e1caaa5', 'reference-count-new.so', 19536, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '188f72bbe7380494802af170135e3ae0435dee08', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'ObReferenceObject', 'dwarf', NULL, 8, 1, 4, 0),
  (2, 4720, 'ObDereferenceObject', 'dwarf', NULL, 8, 1, 4, 0),
  (3, 4736, 'patchlens_case', 'dwarf', NULL, 49, 1, 13, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4712),
  (2, 4720, 4728),
  (3, 4736, 4785);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4712, 4, 3),
  (2, 2, 4720, 4728, 4, 3),
  (3, 3, 4736, 4785, 13, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'8b07', 'MOV', 'EAX, dword ptr [RDI]', 'mov eax dwordptr[ rdi ]'),
  (1, 1, 4706, X'83c001', 'ADD', 'EAX, 0x1', 'add eax 0x1'),
  (1, 2, 4709, X'8907', 'MOV', 'dword ptr [RDI], EAX', 'mov dwordptr[ rdi ] eax'),
  (1, 3, 4711, X'c3', 'RET', '', 'ret'),
  (2, 0, 4720, X'8b07', 'MOV', 'EAX, dword ptr [RDI]', 'mov eax dwordptr[ rdi ]'),
  (2, 1, 4722, X'83e801', 'SUB', 'EAX, 0x1', 'sub eax 0x1'),
  (2, 2, 4725, X'8907', 'MOV', 'dword ptr [RDI], EAX', 'mov dwordptr[ rdi ] eax'),
  (2, 3, 4727, X'c3', 'RET', '', 'ret'),
  (3, 0, 4736, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (3, 1, 4740, X'4883ec10', 'SUB', 'RSP, 0x10', 'sub rsp 0x10'),
  (3, 2, 4744, X'89fa', 'MOV', 'EDX, EDI', 'mov edx edi'),
  (3, 3, 4746, X'488d7c240c', 'LEA', 'RDI, [RSP + 0xc]', 'lea rdi var0'),
  (3, 4, 4751, X'c744240c01000000', 'MOV', 'dword ptr [RSP + 0xc], 0x1', 'mov var0 0x1'),
  (3, 5, 4759, X'83e23f', 'AND', 'EDX, 0x3f', 'and edx 0x3f'),
  (3, 6, 4762, X'e8c1ffffff', 'CALL', '0x00101260', 'call fn:1'),
  (3, 7, 4767, X'8b44240c', 'MOV', 'EAX, dword ptr [RSP + 0xc]', 'mov eax var0'),
  (3, 8, 4771, X'01c2', 'ADD', 'EDX, EAX', 'add edx eax'),
  (3, 9, 4773, X'e8c6ffffff', 'CALL', '0x00101270', 'call fn:2'),
  (3, 10, 4778, X'89d0', 'MOV', 'EAX, EDX', 'mov eax edx'),
  (3, 11, 4780, X'4883c410', 'ADD', 'RSP, 0x10', 'add rsp 0x10'),
  (3, 12, 4784, X'c3', 'RET', '', 'ret');

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (3, 0, 4762, 1, NULL, 'direct'),
  (3, 1, 4773, 2, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4706, 'const', '0x1'),
  (2, 2, 4722, 'const', '0x1'),
  (3, 3, 4740, 'const', '0x10'),
  (3, 3, 4751, 'const', '0x1'),
  (3, 3, 4759, 'const', '0x3f'),
  (3, 3, 4780, 'const', '0x10');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":2,"INT_ADD":2,"INT_AND":2,"INT_CARRY":1,"INT_EQUAL":2,"INT_SCARRY":1,"INT_SLESS":1,"INT_ZEXT":2,"LOAD":2,"POPCOUNT":1,"RETURN":1,"STORE":1}'),
  (2, 'pcode', '{"COPY":2,"INT_ADD":1,"INT_AND":2,"INT_EQUAL":2,"INT_LESS":1,"INT_SBORROW":1,"INT_SLESS":1,"INT_SUB":1,"INT_ZEXT":2,"LOAD":2,"POPCOUNT":1,"RETURN":1,"STORE":1}'),
  (3, 'pcode', '{"CALL":2,"COPY":7,"INT_ADD":6,"INT_AND":9,"INT_CARRY":2,"INT_EQUAL":8,"INT_LESS":1,"INT_SBORROW":1,"INT_SCARRY":2,"INT_SLESS":4,"INT_SUB":3,"INT_ZEXT":5,"LOAD":2,"POPCOUNT":4,"RETURN":1,"STORE":3}');
