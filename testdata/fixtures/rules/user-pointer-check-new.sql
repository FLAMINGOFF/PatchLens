-- PLX fixture rows from the synthetic user-pointer-check new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('cbffb4318f5c291be90ca991a20dbd25e0a9340ea0c5a1d02ae20a54dced09b8', 'user-pointer-check-new.so', 19544, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '5281e2914a8b43934fce748742f14c6b06f08e81', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'ProbeForRead', 'dwarf', NULL, 17, 1, 5, 0),
  (2, 4736, 'patchlens_case', 'dwarf', NULL, 48, 3, 16, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4721),
  (2, 4736, 4784);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4721, 5, 3),
  (2, 2, 4736, 4744, 3, 1),
  (3, 2, 4744, 4768, 7, 2),
  (4, 2, 4768, 4784, 6, 2);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'488d05990d0000', 'LEA', 'RAX, [0x102000]', 'lea rax g:sample'),
  (1, 1, 4711, X'4839f8', 'CMP', 'RAX, RDI', 'cmp rax rdi'),
  (1, 2, 4714, X'0f94c0', 'SETZ', 'AL', 'setz al'),
  (1, 3, 4717, X'0fb6c0', 'MOVZX', 'EAX, AL', 'movzx eax al'),
  (1, 4, 4720, X'c3', 'RET', '', 'ret'),
  (2, 0, 4736, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (2, 1, 4740, X'85ff', 'TEST', 'EDI, EDI', 'test edi edi'),
  (2, 2, 4742, X'7418', 'JZ', '0x001012a0', 'jz bb:2'),
  (3, 0, 4744, X'488d3d710d0000', 'LEA', 'RDI, [0x102000]', 'lea rdi g:sample'),
  (3, 1, 4751, X'e8ccffffff', 'CALL', '0x00101260', 'call fn:1'),
  (3, 2, 4756, X'83f801', 'CMP', 'EAX, 0x1', 'cmp eax 0x1'),
  (3, 3, 4759, X'19c0', 'SBB', 'EAX, EAX', 'sbb eax eax'),
  (3, 4, 4761, X'83e0e3', 'AND', 'EAX, 0xffffffe3', 'and eax imm'),
  (3, 5, 4764, X'83c007', 'ADD', 'EAX, 0x7', 'add eax 0x7'),
  (3, 6, 4767, X'c3', 'RET', '', 'ret'),
  (4, 0, 4768, X'31ff', 'XOR', 'EDI, EDI', 'xor edi edi'),
  (4, 1, 4770, X'e8b9ffffff', 'CALL', '0x00101260', 'call fn:1'),
  (4, 2, 4775, X'83f801', 'CMP', 'EAX, 0x1', 'cmp eax 0x1'),
  (4, 3, 4778, X'19c0', 'SBB', 'EAX, EAX', 'sbb eax eax'),
  (4, 4, 4780, X'83e0ea', 'AND', 'EAX, 0xffffffea', 'and eax imm'),
  (4, 5, 4783, X'c3', 'RET', '', 'ret');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (2, 3, 'false', -1),
  (2, 4, 'true', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4751, 1, NULL, 'direct'),
  (2, 1, 4770, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4704, 'const', '0x102000'),
  (1, 1, 4704, 'global', 'sample'),
  (2, 3, 4744, 'const', '0x102000'),
  (2, 3, 4744, 'global', 'sample'),
  (2, 3, 4756, 'const', '0x1'),
  (2, 3, 4761, 'const', '0xffffffe3'),
  (2, 3, 4764, 'const', '0x7'),
  (2, 4, 4775, 'const', '0x1'),
  (2, 4, 4780, 'const', '0xffffffea');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":3,"INT_ADD":1,"INT_AND":2,"INT_EQUAL":2,"INT_LESS":1,"INT_SBORROW":1,"INT_SLESS":1,"INT_SUB":1,"INT_ZEXT":2,"LOAD":1,"POPCOUNT":1,"RETURN":1}'),
  (2, 'pcode', '{"BOOL_OR":2,"BOOL_XOR":2,"CALL":2,"CBRANCH":1,"COPY":11,"INT_ADD":3,"INT_AND":21,"INT_CARRY":1,"INT_EQUAL":18,"INT_LESS":6,"INT_SBORROW":6,"INT_SCARRY":1,"INT_SLESS":9,"INT_SUB":8,"INT_XOR":1,"INT_ZEXT":8,"LOAD":2,"POPCOUNT":9,"RETURN":2,"STORE":2}');
