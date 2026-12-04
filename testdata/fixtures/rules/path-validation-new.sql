-- PLX fixture rows from the synthetic path-validation new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('0c8eaa4a24182dee92b7400ed8e7e6ef253907fa8ee557be6699f1ffbf2446fd', 'path-validation-new.so', 19440, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '50edbaee3b7ae697efbd5e317afe1bf91972b33d', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'IsParentComponent', 'dwarf', NULL, 24, 4, 10, 32),
  (2, 4736, 'patchlens_case', 'dwarf', NULL, 47, 3, 13, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4712),
  (1, 4720, 4736),
  (2, 4736, 4783);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4711, 3, 1),
  (2, 1, 4711, 4712, 1, 2),
  (3, 1, 4720, 4726, 2, 0),
  (4, 1, 4726, 4736, 4, 2),
  (5, 2, 4736, 4779, 11, 1),
  (6, 2, 4779, 4782, 1, 0),
  (7, 2, 4782, 4783, 1, 2);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'31c0', 'XOR', 'EAX, EAX', 'xor eax eax'),
  (1, 1, 4706, X'803f2e', 'CMP', 'byte ptr [RDI], 0x2e', 'cmp byteptr[ rdi ] 0x2e'),
  (1, 2, 4709, X'7409', 'JZ', '0x00101270', 'jz bb:2'),
  (2, 0, 4711, X'c3', 'RET', '', 'ret'),
  (3, 0, 4720, X'807f012e', 'CMP', 'byte ptr [RDI + 0x1], 0x2e', 'cmp byteptr[ rdi + 0x1 ] 0x2e'),
  (3, 1, 4724, X'75f1', 'JNZ', '0x00101267', 'jnz bb:1'),
  (4, 0, 4726, X'31c0', 'XOR', 'EAX, EAX', 'xor eax eax'),
  (4, 1, 4728, X'807f0200', 'CMP', 'byte ptr [RDI + 0x2], 0x0', 'cmp byteptr[ rdi + 0x2 ] 0x0'),
  (4, 2, 4732, X'0f94c0', 'SETZ', 'AL', 'setz al'),
  (4, 3, 4735, X'c3', 'RET', '', 'ret'),
  (5, 0, 4736, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (5, 1, 4740, X'85ff', 'TEST', 'EDI, EDI', 'test edi edi'),
  (5, 2, 4742, X'488d05730d0000', 'LEA', 'RAX, [0x102000]', 'lea rax g'),
  (5, 3, 4749, X'488d156f0d0000', 'LEA', 'RDX, [0x102003]', 'lea rdx g'),
  (5, 4, 4756, X'480f44d0', 'CMOVZ', 'RDX, RAX', 'cmovz rdx rax'),
  (5, 5, 4760, X'4889d7', 'MOV', 'RDI, RDX', 'mov rdi rdx'),
  (5, 6, 4763, X'e8c0ffffff', 'CALL', '0x00101260', 'call fn:1'),
  (5, 7, 4768, X'89c1', 'MOV', 'ECX, EAX', 'mov ecx eax'),
  (5, 8, 4770, X'b8eaffffff', 'MOV', 'EAX, 0xffffffea', 'mov rax imm'),
  (5, 9, 4775, X'85c9', 'TEST', 'ECX, ECX', 'test ecx ecx'),
  (5, 10, 4777, X'7503', 'JNZ', '0x001012ae', 'jnz bb:2'),
  (6, 0, 4779, X'0fb602', 'MOVZX', 'EAX, byte ptr [RDX]', 'movzx eax byteptr[ rdx ]'),
  (7, 0, 4782, X'c3', 'RET', '', 'ret');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (1, 2, 'false', -1),
  (1, 3, 'true', -1),
  (3, 2, 'true', -1),
  (3, 4, 'false', -1),
  (5, 6, 'false', -1),
  (5, 7, 'true', -1),
  (6, 7, 'fallthrough', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4763, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4706, 'const', '0x2e'),
  (1, 3, 4720, 'const', '0x2e'),
  (1, 4, 4728, 'const', '0x0'),
  (2, 5, 4742, 'const', '0x102000'),
  (2, 5, 4742, 'global', 'DAT_00102000'),
  (2, 5, 4749, 'const', '0x102003'),
  (2, 5, 4749, 'global', 'DAT_00102003'),
  (2, 5, 4760, 'global', 'DAT_00102000'),
  (2, 5, 4760, 'global', 'DAT_00102003'),
  (2, 5, 4770, 'const', '0xffffffea');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"BOOL_NEGATE":1,"CBRANCH":2,"COPY":8,"INT_ADD":4,"INT_AND":10,"INT_EQUAL":10,"INT_LESS":3,"INT_SBORROW":3,"INT_SLESS":5,"INT_SUB":3,"INT_XOR":2,"INT_ZEXT":2,"LOAD":5,"POPCOUNT":5,"RETURN":2}'),
  (2, 'pcode', '{"BOOL_NEGATE":2,"CALL":1,"CBRANCH":2,"COPY":11,"INT_ADD":1,"INT_AND":6,"INT_EQUAL":4,"INT_SLESS":2,"INT_SUB":1,"INT_ZEXT":3,"LOAD":2,"POPCOUNT":2,"RETURN":1,"STORE":1}');
