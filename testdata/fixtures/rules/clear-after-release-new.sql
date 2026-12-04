-- PLX fixture rows from the synthetic clear-after-release new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('270c6de379ab15a422f6a9063bf00d390552bebf495049f3127dd2bb056af6e5', 'clear-after-release-new.so', 19416, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', 'e9d35db0fbd4667bc209777fd4cbd828b8a4b2ad', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'ExFreePoolWithTag', 'dwarf', NULL, 6, 1, 3, 0),
  (2, 4720, 'patchlens_case', 'dwarf', NULL, 46, 1, 10, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4710),
  (2, 4720, 4766);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4710, 3, 3),
  (2, 2, 4720, 4766, 10, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'8b07', 'MOV', 'EAX, dword ptr [RDI]', 'mov eax dwordptr[ rdi ]'),
  (1, 1, 4706, X'0fb6c0', 'MOVZX', 'EAX, AL', 'movzx eax al'),
  (1, 2, 4709, X'c3', 'RET', '', 'ret'),
  (2, 0, 4720, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (2, 1, 4724, X'4883ec10', 'SUB', 'RSP, 0x10', 'sub rsp 0x10'),
  (2, 2, 4728, X'488d442404', 'LEA', 'RAX, [RSP + 0x4]', 'lea rax var0'),
  (2, 3, 4733, X'897c2404', 'MOV', 'dword ptr [RSP + 0x4], EDI', 'mov var0 edi'),
  (2, 4, 4737, X'4889442408', 'MOV', 'qword ptr [RSP + 0x8], RAX', 'mov var1 rax'),
  (2, 5, 4742, X'488b7c2408', 'MOV', 'RDI, qword ptr [RSP + 0x8]', 'mov rdi var1'),
  (2, 6, 4747, X'e8d0ffffff', 'CALL', '0x00101260', 'call fn:1'),
  (2, 7, 4752, X'48c744240800000000', 'MOV', 'qword ptr [RSP + 0x8], 0x0', 'mov var1 0x0'),
  (2, 8, 4761, X'4883c410', 'ADD', 'RSP, 0x10', 'add rsp 0x10'),
  (2, 9, 4765, X'c3', 'RET', '', 'ret');

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4747, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (2, 2, 4724, 'const', '0x10'),
  (2, 2, 4752, 'const', '0x0'),
  (2, 2, 4761, 'const', '0x10');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":1,"INT_ADD":1,"INT_ZEXT":3,"LOAD":2,"RETURN":1}'),
  (2, 'pcode', '{"CALL":1,"COPY":5,"INT_ADD":7,"INT_AND":4,"INT_CARRY":1,"INT_EQUAL":4,"INT_LESS":1,"INT_SBORROW":1,"INT_SCARRY":1,"INT_SLESS":2,"INT_SUB":2,"LOAD":2,"POPCOUNT":2,"RETURN":1,"STORE":4}');
