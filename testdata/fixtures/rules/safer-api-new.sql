-- PLX fixture rows from the synthetic safer-api new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('fcb1a768002033637d68d3bbc3a09461d72808b30281dac79240f464e544d650', 'safer-api-new.so', 19584, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '7638c02deab7bca666acc30091d34645f7183b60', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4464, 'memcpy_s', 'dwarf', NULL, 35, 3, 10, 0),
  (2, 4512, 'patchlens_case', 'dwarf', NULL, 64, 1, 14, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4464, 4499),
  (2, 4512, 4576);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4464, 4480, 3, 1),
  (2, 1, 4480, 4496, 5, 0),
  (3, 1, 4496, 4499, 2, 2),
  (4, 2, 4512, 4576, 14, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4464, X'31c0', 'XOR', 'EAX, EAX', 'xor eax eax'),
  (1, 1, 4466, X'66662e0f1f840000000000', 'NOP', 'dword ptr CS:[RAX + RAX*0x1]', 'nop dwordptr cs :[ rax + rax * 0x1 ]'),
  (1, 2, 4477, X'0f1f00', 'NOP', 'dword ptr [RAX]', 'nop dwordptr[ rax ]'),
  (2, 0, 4480, X'0fb60c06', 'MOVZX', 'ECX, byte ptr [RSI + RAX*0x1]', 'movzx ecx byteptr[ rsi + rax * 0x1 ]'),
  (2, 1, 4484, X'880c07', 'MOV', 'byte ptr [RDI + RAX*0x1], CL', 'mov byteptr[ rdi + rax * 0x1 ] cl'),
  (2, 2, 4487, X'4883c001', 'ADD', 'RAX, 0x1', 'add rax 0x1'),
  (2, 3, 4491, X'4839c2', 'CMP', 'RDX, RAX', 'cmp rdx rax'),
  (2, 4, 4494, X'75f0', 'JNZ', '0x00101180', 'jnz bb:1'),
  (3, 0, 4496, X'31c0', 'XOR', 'EAX, EAX', 'xor eax eax'),
  (3, 1, 4498, X'c3', 'RET', '', 'ret'),
  (4, 0, 4512, X'4883ec10', 'SUB', 'RSP, 0x10', 'sub rsp 0x10'),
  (4, 1, 4516, X'b802030000', 'MOV', 'EAX, 0x302', 'mov rax 0x302'),
  (4, 2, 4521, X'40887c2408', 'MOV', 'byte ptr [RSP + 0x8], DIL', 'mov var0 dil'),
  (4, 3, 4526, X'83e703', 'AND', 'EDI, 0x3', 'and edi 0x3'),
  (4, 4, 4529, X'488d742408', 'LEA', 'RSI, [RSP + 0x8]', 'lea rsi var0'),
  (4, 5, 4534, X'488d5701', 'LEA', 'RDX, [RDI + 0x1]', 'lea rdx [ rdi + 0x1 ]'),
  (4, 6, 4538, X'488d7c240c', 'LEA', 'RDI, [RSP + 0xc]', 'lea rdi var3'),
  (4, 7, 4543, X'6689442409', 'MOV', 'word ptr [RSP + 0x9], AX', 'mov var1 ax'),
  (4, 8, 4548, X'c644240b04', 'MOV', 'byte ptr [RSP + 0xb], 0x4', 'mov var2 0x4'),
  (4, 9, 4553, X'c744240c00000000', 'MOV', 'dword ptr [RSP + 0xc], 0x0', 'mov var3 0x0'),
  (4, 10, 4561, X'e89affffff', 'CALL', '0x00101170', 'call fn:1'),
  (4, 11, 4566, X'0fb644140b', 'MOVZX', 'EAX, byte ptr [RSP + RDX*0x1 + 0xb]', 'movzx eax byteptr[ rsp + rdx * 0x1 + 0xb ]'),
  (4, 12, 4571, X'4883c410', 'ADD', 'RSP, 0x10', 'add rsp 0x10'),
  (4, 13, 4575, X'c3', 'RET', '', 'ret');

INSERT INTO edge (src_block, dst_block, kind, case_idx) VALUES
  (1, 2, 'fallthrough', -1),
  (2, 2, 'true', -1),
  (2, 3, 'false', -1);

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4561, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 2, 4487, 'const', '0x1'),
  (2, 4, 4512, 'const', '0x10'),
  (2, 4, 4516, 'const', '0x302'),
  (2, 4, 4526, 'const', '0x3'),
  (2, 4, 4548, 'const', '0x4'),
  (2, 4, 4553, 'const', '0x0'),
  (2, 4, 4571, 'const', '0x10');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"BOOL_NEGATE":1,"CBRANCH":1,"COPY":6,"INT_ADD":5,"INT_AND":8,"INT_CARRY":1,"INT_EQUAL":8,"INT_LESS":1,"INT_MULT":3,"INT_SBORROW":1,"INT_SCARRY":1,"INT_SLESS":4,"INT_SUB":1,"INT_XOR":2,"INT_ZEXT":4,"LOAD":2,"POPCOUNT":4,"RETURN":1,"STORE":1}'),
  (2, 'pcode', '{"CALL":1,"COPY":10,"INT_ADD":11,"INT_AND":7,"INT_CARRY":1,"INT_EQUAL":6,"INT_LESS":1,"INT_MULT":1,"INT_SBORROW":1,"INT_SCARRY":1,"INT_SLESS":3,"INT_SUB":2,"INT_ZEXT":3,"LOAD":2,"POPCOUNT":3,"RETURN":1,"STORE":5}');
