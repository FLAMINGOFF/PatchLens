-- PLX fixture rows from the synthetic null-check new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('8ce7363f8090e76f6082441d9bf415fac903872aede458d4e7b6915dcff1c317', 'null-check-new.so', 19344, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '966e51e648e1b3de475a460dfd2bb96f1582bd6d', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4464, 'SelectSample', 'dwarf', NULL, 19, 1, 5, 0),
  (2, 4496, 'ReadOptional', 'dwarf', NULL, 3, 1, 2, 0),
  (3, 4512, 'patchlens_case', 'dwarf', NULL, 21, 3, 7, 96);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4464, 4483),
  (2, 4496, 4499),
  (3, 4512, 4527),
  (3, 4528, 4534);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4464, 4483, 5, 3),
  (2, 2, 4496, 4499, 2, 3),
  (3, 3, 4512, 4525, 4, 1),
  (4, 3, 4525, 4527, 1, 8),
  (5, 3, 4528, 4534, 2, 2);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4464, X'85ff', 'TEST', 'EDI, EDI', 'test edi edi'),
  (1, 1, 4466, X'ba00000000', 'MOV', 'EDX, 0x0', 'mov rdx 0x0'),
  (1, 2, 4471, X'488d05820e0000', 'LEA', 'RAX, [0x102000]', 'lea rax g:sample'),
  (1, 3, 4478, X'480f44c2', 'CMOVZ', 'RAX, RDX', 'cmovz rax rdx'),
  (1, 4, 4482, X'c3', 'RET', '', 'ret'),
  (2, 0, 4496, X'8b07', 'MOV', 'EAX, dword ptr [RDI]', 'mov eax dwordptr[ rdi ]'),
  (2, 1, 4498, X'c3', 'RET', '', 'ret'),
  (3, 0, 4512, X'e8cbffffff', 'CALL', '0x00101170', 'call fn:1'),
  (3, 1, 4517, X'4889c7', 'MOV', 'RDI, RAX', 'mov rdi rax'),
  (3, 2, 4520, X'4885c0', 'TEST', 'RAX, RAX', 'test rax rax'),
  (3, 3, 4523, X'7403', 'JZ', '0x001011b0', 'jz bb:2'),
  (4, 0, 4525, X'ebe1', 'JMP', '0x00101190', 'jmp fn:2'),
  (5, 0, 4528, X'b8eaffffff', 'MOV', 'EAX, 0xffffffea', 'mov rax imm'),
  (5, 1, 4533, X'c3', 'RET', '', 'ret');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (3, 4, 'false', -1),
  (3, 5, 'true', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (3, 0, 4512, 1, NULL, 'direct'),
  (3, 1, 4525, 2, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4466, 'const', '0x0'),
  (1, 1, 4471, 'const', '0x102000'),
  (1, 1, 4471, 'global', 'sample'),
  (3, 5, 4528, 'const', '0xffffffea');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"BOOL_NEGATE":1,"CBRANCH":1,"COPY":6,"INT_ADD":1,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"LOAD":1,"POPCOUNT":1,"RETURN":1}'),
  (2, 'pcode', '{"COPY":1,"INT_ADD":1,"INT_ZEXT":1,"LOAD":2,"RETURN":1}'),
  (3, 'pcode', '{"BRANCH":1,"CALL":1,"CBRANCH":1,"COPY":4,"INT_ADD":1,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"INT_SUB":1,"LOAD":1,"POPCOUNT":1,"RETURN":1,"STORE":1}');
