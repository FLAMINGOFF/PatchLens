from dataclasses import dataclass
from types import SimpleNamespace

from patchlens.backends.ghidra._operands import Operand, operands_for


@dataclass(frozen=True)
class Address:
    value: int

    def getAddressSpace(self) -> str:
        return "ram"

    def getNewAddress(self, value: int) -> "Address":
        return Address(value)


@dataclass(frozen=True)
class Register:
    name: str

    def getBaseRegister(self) -> "Register":
        return self

    def getName(self) -> str:
        return self.name


@dataclass(frozen=True)
class Scalar:
    value: int
    signed: bool = True

    def getValue(self) -> int:
        return self.value

    def getSignedValue(self) -> int:
        return self.value

    def isSigned(self) -> bool:
        return self.signed


@dataclass(frozen=True)
class Slot:
    raw: str
    register: Register | None = None
    scalar: Scalar | None = None
    address: Address | None = None
    pieces: tuple[object, ...] = ()
    objects: tuple[object, ...] = ()
    refs: tuple[object, ...] = ()


def _operands(
    *slots: Slot,
    mnemonic: str = "mov",
    jump: bool = False,
    call: tuple[int | None, str | None] | None = None,
    blocks: dict[Address, int] | None = None,
    data: dict[Address, object] | None = None,
    labels: dict[Address, object] | None = None,
) -> list[Operand]:
    flow = SimpleNamespace(
        isCall=lambda: call is not None, isJump=lambda: jump, isComputed=lambda: False
    )
    instruction = SimpleNamespace(
        getNumOperands=lambda: len(slots),
        getMnemonicString=lambda: mnemonic,
        getFlowType=lambda: flow,
        getOperandReferences=lambda i: slots[i].refs,
        getDefaultOperandRepresentation=lambda i: slots[i].raw,
        getDefaultOperandRepresentationList=lambda i: slots[i].pieces,
        getAddress=lambda i: slots[i].address,
        getRegister=lambda i: slots[i].register,
        getScalar=lambda i: slots[i].scalar,
        getOpObjects=lambda i: slots[i].objects,
    )
    return operands_for(
        instruction,
        call=call,
        base=Address(0),
        function_ids={},
        block_indices=dict(blocks or {}),
        listing=SimpleNamespace(getDefinedDataContaining=(data or {}).get),
        symbols=SimpleNamespace(getPrimarySymbol=(labels or {}).get),
    )


def test_aarch64_bit_branch_keeps_register_and_bit_index() -> None:
    address = Address(0x1234)
    assert _operands(
        Slot("x2", register=Register("x2")),
        Slot("#5", scalar=Scalar(5)),
        Slot("0x1234", address=address),
        jump=True,
        blocks={address: 3},
    ) == [("register", 0, "x2"), ("immediate", 5, ""), ("block", 3, "")]


def _data_ref(address: Address) -> SimpleNamespace:
    return SimpleNamespace(
        isStackReference=lambda: False,
        isExternalReference=lambda: False,
        isMemoryReference=lambda: True,
        getReferenceType=lambda: SimpleNamespace(
            isData=lambda: True, isFlow=lambda: False
        ),
        getToAddress=lambda: address,
    )


def test_rip_relative_data_references_ignore_relocated_displacements() -> None:
    string = Address(0x2214)
    global_ = Address(0x2230)
    unnamed = Address(0x2238)
    data = SimpleNamespace(hasStringValue=lambda: True, getValue=lambda: "same text")
    symbol = SimpleNamespace(getSource=lambda: "Imported", getName=lambda: "counter")
    assert _operands(
        Slot("[RIP + 0x2f4]", refs=(_data_ref(string),)),
        Slot("[RIP + 0x310]", refs=(_data_ref(global_),)),
        Slot("[RIP + 0x318]", refs=(_data_ref(unnamed),)),
        data={string: data},
        labels={global_: symbol},
    ) == [("string", 0, "same text"), ("global", 0, "counter"), ("global", 0, "")]


def test_resolved_call_over_memory_operand() -> None:
    operand = Slot("qword ptr [RIP + 0x234]", refs=(_data_ref(Address(0x588)),))
    assert _operands(operand, call=(None, "sample.dll!External")) == [
        ("import", 0, "sample.dll!External")
    ]
    assert _operands(operand, call=(8, None)) == [("function", 8, "")]


def test_stack_reference_over_displacement_and_conservative_fallback() -> None:
    stack = SimpleNamespace(isStackReference=lambda: True, getStackOffset=lambda: -24)
    sp, rax, rbx = Register("rsp"), Register("rax"), Register("rbx")
    assert _operands(
        Slot("[RSP + 16]", refs=(stack,), objects=(sp, Scalar(16))),
        Slot("[RSP + 8]", objects=(sp, Scalar(8))),
        Slot(
            "[RAX + RBX*4]",
            objects=(rax, rbx, Scalar(4)),
            pieces=("[", rax, "+", rbx, "*", Scalar(4), "]"),
        ),
    ) == [
        ("stack", -24, ""),
        ("stack", 8, ""),
        ("text", 0, "["),
        ("register", 0, "rax"),
        ("text", 0, "+"),
        ("register", 0, "rbx"),
        ("text", 0, "*"),
        ("immediate", 4, ""),
        ("text", 0, "]"),
    ]


def test_unannotated_frame_register_remains_a_generic_memory_operand() -> None:
    fp = Register("x29")
    displacement = Scalar(12)
    assert _operands(
        Slot(
            "[x29, #0xc]",
            objects=(fp, displacement),
            pieces=("[", fp, ",", " ", "#", displacement, "]"),
        ),
    ) == [
        ("text", 0, "["),
        ("register", 0, "x29"),
        ("text", 0, ", #"),
        ("immediate", 12, ""),
        ("text", 0, "]"),
    ]


def test_arm_post_index_retains_registers_and_advances_old_stack_pointer() -> None:
    stack = SimpleNamespace(
        isStackReference=lambda: True,
        getStackOffset=lambda: -16,
        getReferenceType=lambda: SimpleNamespace(
            isFlow=lambda: False, isData=lambda: False
        ),
    )
    sp = Register("sp")
    assert _operands(
        Slot("x29", register=Register("x29"), refs=(stack,)),
        Slot("x30", register=Register("x30")),
        Slot("[sp], #0x10", objects=(sp, Scalar(16))),
        mnemonic="ldp",
    ) == [
        ("register", 0, "x29"),
        ("register", 0, "x30"),
        ("stack", -16, ""),
        ("text", 0, ","),
        ("immediate", 16, ""),
    ]


def test_arm_pc_relative_scalar_is_not_an_immediate() -> None:
    address = Address(0x2000)
    data = SimpleNamespace(hasStringValue=lambda: True, getValue=lambda: "label")
    assert _operands(
        Slot("x8", register=Register("x8")),
        Slot("0x2000", scalar=Scalar(address.value)),
        mnemonic="adr",
        data={address: data},
    ) == [("register", 0, "x8"), ("string", 0, "label")]


def test_unsigned_java_long_does_not_turn_into_small_negative_immediate() -> None:
    assert _operands(
        Slot("-1", scalar=Scalar(-1)),
        Slot("0xffffffffffffffff", scalar=Scalar(-1, False)),
    ) == [("immediate", -1, ""), ("immediate", 0x10000, "")]
