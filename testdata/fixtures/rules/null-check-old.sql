-- PLX fixture rows from the synthetic null-check old sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('16bb6bbf215c457fdd5d46ac7b7b1f7361caf904cd80ddc13d75d106d277285a', 'null-check-old.so', 19320, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', 'd68963ddf58f1d1dbcf802bdce42b84c83fcfb67', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4464, 'SelectSample', 'dwarf', NULL, 19, 1, 5, 0),
  (2, 4496, 'ReadOptional', 'dwarf', NULL, 10, 3, 5, 0),
  (3, 4512, 'patchlens_case', 'dwarf', NULL, 10, 1, 3, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4464, 4483),
  (2, 4496, 4506),
  (3, 4512, 4522);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4464, 4483, 5, 3),
  (2, 2, 4496, 4503, 3, 1),
  (3, 2, 4503, 4505, 1, 0),
  (4, 2, 4505, 4506, 1, 2),
  (5, 3, 4512, 4522, 3, 9);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4464, X'85ff', 'TEST', 'EDI, EDI', 'test edi edi'),
  (1, 1, 4466, X'ba00000000', 'MOV', 'EDX, 0x0', 'mov rdx 0x0'),
  (1, 2, 4471, X'488d05820e0000', 'LEA', 'RAX, [0x102000]', 'lea rax g:sample'),
  (1, 3, 4478, X'480f44c2', 'CMOVZ', 'RAX, RDX', 'cmovz rax rdx'),
  (1, 4, 4482, X'c3', 'RET', '', 'ret'),
  (2, 0, 4496, X'31c0', 'XOR', 'EAX, EAX', 'xor eax eax'),
  (2, 1, 4498, X'4885ff', 'TEST', 'RDI, RDI', 'test rdi rdi'),
  (2, 2, 4501, X'7402', 'JZ', '0x00101199', 'jz bb:2'),
  (3, 0, 4503, X'8b07', 'MOV', 'EAX, dword ptr [RDI]', 'mov eax dwordptr[ rdi ]'),
  (4, 0, 4505, X'c3', 'RET', '', 'ret'),
  (5, 0, 4512, X'e8cbffffff', 'CALL', '0x00101170', 'call fn:1'),
  (5, 1, 4517, X'4889c7', 'MOV', 'RDI, RAX', 'mov rdi rax'),
  (5, 2, 4520, X'ebe6', 'JMP', '0x00101190', 'jmp fn:2');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (2, 3, 'false', -1),
  (2, 4, 'true', -1),
  (3, 4, 'fallthrough', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (3, 0, 4512, 1, NULL, 'direct'),
  (3, 1, 4520, 2, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4466, 'const', '0x0'),
  (1, 1, 4471, 'const', '0x102000'),
  (1, 1, 4471, 'global', 'sample');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"BOOL_NEGATE":1,"CBRANCH":1,"COPY":6,"INT_ADD":1,"INT_AND":3,"INT_EQUAL":2,"INT_SLESS":1,"LOAD":1,"POPCOUNT":1,"RETURN":1}'),
  (2, 'pcode', '{"CBRANCH":1,"COPY":5,"INT_ADD":1,"INT_AND":5,"INT_EQUAL":4,"INT_SLESS":2,"INT_XOR":1,"INT_ZEXT":2,"LOAD":2,"POPCOUNT":2,"RETURN":1}'),
  (3, 'pcode', '{"BRANCH":1,"CALL":1,"COPY":1,"INT_SUB":1,"STORE":1}');
