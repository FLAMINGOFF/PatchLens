-- PLX fixture rows from the synthetic memory-initialization new sample (GCC x86-64).
-- Only patchlens_case and its referenced helpers are retained.

INSERT INTO meta (key, value) VALUES
  ('schema_version', '1'),
  ('backend', 'ghidra'),
  ('backend_version', '12.1.4'),
  ('analysis_options', '{}'),
  ('patchlens_version', '0.1.0'),
  ('created_at', '2000-01-01T00:00:00Z');

INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian, image_base, compiler, symbol_source, debug_id, version_info) VALUES
  ('52e3a13949633a5d2c9552ef90a1da5d900000f50ce285b4963e39ef5f6f5da1', 'memory-initialization-new.so', 19560, 'elf', 'x86_64', 64, 'le', 1048576, 'unknown', 'dwarf', '6174849545eb22ad3632943c35ddf5ee4e1ccf7f', NULL);

INSERT INTO function (id, entry_rva, name, name_source, demangled, size, n_blocks, n_insns, flags) VALUES
  (1, 4704, 'RtlZeroMemory', 'dwarf', NULL, 16, 1, 5, 0),
  (2, 4720, 'patchlens_case', 'dwarf', NULL, 41, 1, 10, 64);

INSERT INTO function_chunk (function_id, start_rva, end_rva) VALUES
  (1, 4704, 4720),
  (2, 4720, 4761);

INSERT INTO block (id, function_id, start_rva, end_rva, n_insns, flags) VALUES
  (1, 1, 4704, 4720, 5, 3),
  (2, 2, 4720, 4761, 10, 3);

INSERT INTO insn (block_id, idx, rva, bytes, mnemonic, operands, norm) VALUES
  (1, 0, 4704, X'c60700', 'MOV', 'byte ptr [RDI], 0x0', 'mov byteptr[ rdi ] 0x0'),
  (1, 1, 4707, X'c6470100', 'MOV', 'byte ptr [RDI + 0x1], 0x0', 'mov byteptr[ rdi + 0x1 ] 0x0'),
  (1, 2, 4711, X'c6470200', 'MOV', 'byte ptr [RDI + 0x2], 0x0', 'mov byteptr[ rdi + 0x2 ] 0x0'),
  (1, 3, 4715, X'c6470300', 'MOV', 'byte ptr [RDI + 0x3], 0x0', 'mov byteptr[ rdi + 0x3 ] 0x0'),
  (1, 4, 4719, X'c3', 'RET', '', 'ret'),
  (2, 0, 4720, X'f30f1efa', 'ENDBR64', '', 'endbr64'),
  (2, 1, 4724, X'4883ec10', 'SUB', 'RSP, 0x10', 'sub rsp 0x10'),
  (2, 2, 4728, X'89f8', 'MOV', 'EAX, EDI', 'mov eax edi'),
  (2, 3, 4730, X'83e003', 'AND', 'EAX, 0x3', 'and eax 0x3'),
  (2, 4, 4733, X'488d7c240c', 'LEA', 'RDI, [RSP + 0xc]', 'lea rdi var0'),
  (2, 5, 4738, X'c744240c01020304', 'MOV', 'dword ptr [RSP + 0xc], 0x4030201', 'mov var0 imm'),
  (2, 6, 4746, X'e8d1ffffff', 'CALL', '0x00101260', 'call fn:1'),
  (2, 7, 4751, X'0fb644040c', 'MOVZX', 'EAX, byte ptr [RSP + RAX*0x1 + 0xc]', 'movzx eax byteptr[ rsp + rax * 0x1 + 0xc ]'),
  (2, 8, 4756, X'4883c410', 'ADD', 'RSP, 0x10', 'add rsp 0x10'),
  (2, 9, 4760, X'c3', 'RET', '', 'ret');

INSERT INTO call (caller_id, site_index, site_rva, callee_id, callee_ext, kind) VALUES
  (2, 0, 4746, 1, NULL, 'direct');

INSERT INTO ref (function_id, block_id, insn_rva, kind, value) VALUES
  (1, 1, 4704, 'const', '0x0'),
  (1, 1, 4707, 'const', '0x0'),
  (1, 1, 4711, 'const', '0x0'),
  (1, 1, 4715, 'const', '0x0'),
  (2, 2, 4724, 'const', '0x10'),
  (2, 2, 4730, 'const', '0x3'),
  (2, 2, 4738, 'const', '0x4030201'),
  (2, 2, 4756, 'const', '0x10');

INSERT INTO ir_summary (function_id, ir_kind, op_hist) VALUES
  (1, 'pcode', '{"COPY":4,"INT_ADD":4,"LOAD":1,"RETURN":1,"STORE":4}'),
  (2, 'pcode', '{"CALL":1,"COPY":5,"INT_ADD":6,"INT_AND":7,"INT_CARRY":1,"INT_EQUAL":6,"INT_LESS":1,"INT_MULT":1,"INT_SBORROW":1,"INT_SCARRY":1,"INT_SLESS":3,"INT_SUB":2,"INT_ZEXT":4,"LOAD":2,"POPCOUNT":3,"RETURN":1,"STORE":2}');
