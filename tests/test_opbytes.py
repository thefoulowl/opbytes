import contextlib
import ctypes
import importlib.machinery
import importlib.util
import io
import platform
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
loader = importlib.machinery.SourceFileLoader("opbytes", str(ROOT / "opbytes"))
spec = importlib.util.spec_from_loader("opbytes", loader)
opbytes = importlib.util.module_from_spec(spec)
loader.exec_module(opbytes)


def output(source, bits=64, optimizing=False, bad=None, unique=False, limit=None):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        opbytes.show(source, bits, optimizing, bad, unique, limit)
    return buffer.getvalue()


class Encoding(unittest.TestCase):
    def test_single_instructions(self):
        for source, expected in [("xor edi, edi", "31 FF"), ("syscall", "0F 05"),
                                 ("mov rax, 59", "48 C7 C0 3B 00 00 00"), ("push rax", "50")]:
            self.assertEqual(opbytes.assemble([source], 64).hex(" ").upper(), expected)

    def test_single_output_unchanged(self):
        self.assertEqual(output("xor edi, edi").splitlines()[0], "31 FF  (2 bytes)")

    def test_several_instructions(self):
        text = output("xor esi, esi; push rsi; mov rdi, rsp")
        self.assertIn("31 F6 56 48 89 E7  (6 bytes)", text)
        self.assertIn('"\\x31\\xf6\\x56\\x48\\x89\\xe7"', text)

    def test_labels_resolve(self):
        self.assertIn("B9 05 00 00 00 FF C9 75 FC  (9 bytes)", output("mov ecx, 5; top: dec ecx; jnz top"))

    def test_nothing_flagged_without_bad(self):
        text = output("mov ecx, 5; nop", optimizing=True)
        self.assertNotIn("<-", text)
        self.assertNotIn("Bad bytes", text)
        self.assertNotIn("has 00", output("mov rax, 59", optimizing=True))
        self.assertNotIn("not eax", output("mov rax, 59", optimizing=True))

    def test_file_with_directives(self):
        text = output('lea rdi, [rip+msg]\nret  # done\nmsg: .string "hi"\n')
        self.assertIn("68 69 00  (11 bytes)", text)

    def test_rejected_input(self):
        for source in ("call foo", ".byte 1", ""):
            with self.assertRaises(ValueError):
                opbytes.check(source)
                opbytes.build(source, 64)


class Optimizer(unittest.TestCase):
    def forms(self, instruction, bits=64):
        return {data.hex(" ").upper(): "; ".join(lines)
                for lines, data, notes in opbytes.alternatives(instruction, bits)}

    def test_known_rewrites(self):
        cases = [("mov rax, 59", "6A 3B 58"), ("mov rax, 59", "31 C0 B0 3B"),
                 ("mov rdi, rsp", "54 5F"), ("xor rax, rax", "31 C0"),
                 ("mov rax, -1", "48 83 C8 FF"), ("add rbx, 1", "48 FF C3"),
                 ("sub rcx, 128", "48 83 C1 80"), ("cmp eax, 0", "85 C0"),
                 ("mov eax, 1", "31 C0 40"), ("mov eax, 59", "6A 3B 58")]
        for instruction, expected in cases[:-2]:
            self.assertIn(expected, self.forms(instruction), instruction)
        for instruction, expected in cases[-2:]:
            self.assertIn(expected, self.forms(instruction, 32), instruction)

    def test_null_free_forms_have_no_null(self):
        for instruction in ("mov rax, 0x68732f6e69622f", "mov eax, 0x10ff", "mov r8, 0x100"):
            rows = opbytes.alternatives(instruction, 64, {0})
            self.assertTrue(any(0 not in data for lines, data, notes in rows[1:]), instruction)

    def test_nothing_for_unknown(self):
        self.assertEqual(opbytes.candidates("syscall", 64), [])


class BadBytes(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(opbytes.byteset("00,0a 48"), {0, 0x0A, 0x48})
        self.assertEqual(opbytes.byteset("\\x00\\x0a"), {0, 0x0A})
        for text in ("zz", "1ff", ""):
            with self.assertRaises(Exception):
                opbytes.byteset(text)

    def test_clean_forms_avoid_every_bad_byte(self):
        for bad in ({0}, {0, 0x0A}, {0, 0x48}, {0xFF}, {0, 0xFF, 0xFE}):
            for instruction in ("mov eax, 10", "mov rax, 59", "mov rdi, rsp", "mov eax, 0x10ff",
                                "mov rax, 0x68732f6e69622f", "xor rax, rax"):
                for lines, data, notes in opbytes.alternatives(instruction, 64, bad)[1:]:
                    hit = opbytes.found(data, bad)
                    self.assertEqual(bool(hit), any(n.startswith("has ") for n in notes))

    def test_single_instruction(self):
        text = output("mov rdi, rsp", bad={0x48})
        self.assertIn("Has 48. Equivalent forms without 48:", text)
        self.assertIn("54 5F  push rsp; pop rdi", text)
        self.assertIn("No equivalent form without it is known.", output("syscall", bad={0x05}))

    def test_program(self):
        text = output("mov rax, 59; mov rdi, rsp; syscall", bad={0, 0x48})
        self.assertIn("mov rdi,rsp  <- 48", text)
        self.assertIn("Bad bytes at 0x0 (48), 0x4 (00), 0x5 (00), 0x6 (00), 0x7 (48)", text)
        self.assertIn("  yours: mov rax, 59  ->  48 C7 C0 3B 00 00 00  (7 bytes, has 00 48)", text)
        self.assertIn("    try: push 59; pop rax  ->  6A 3B 58", text)
        self.assertIn("    try: push rsp; pop rdi  ->  54 5F", text)

    def test_unfixable_listed(self):
        text = output("add rax, rbx; nop", bad={0x48})
        self.assertIn("  yours: add rax, rbx  (no replacement known)", text)


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64",
                     "runs generated code natively")
class Equivalence(unittest.TestCase):
    """Run every suggested form and check it leaves the destination like the original."""

    CASES = ["mov rax, 59", "mov eax, 59", "mov rdi, 0", "xor rax, rax", "sub esi, esi",
             "and rdx, 0", "mov rax, -1", "mov eax, -1", "or rbx, -1", "mov r8, 0x100",
             "mov r12d, 1", "mov rax, 0x68732f6e69622f", "mov eax, 0x10ff",
             "mov rcx, 0x7fffffff", "mov rax, 0x80000000", "mov rdi, -0x80000000",
             "mov rdi, rbx", "mov esi, ebx", "mov r9, r14", "add rbx, 1", "sub ecx, -1",
             "add r10, -1", "sub rcx, 128", "add ax, 128", "cmp eax, 0", "mov eax, 10",
             "mov ebx, 0xff00ff"]
    BAD = [opbytes.NONE, {0}, {0, 0x0A}, {0, 0x48}, {0x48}, {0xFF}, {0, 0xFF, 0xFE}]
    PROGRAMS = [
        "mov rax, 0x68732f6e69622f\npush rax\nmov rdi, rsp\nxor esi, esi\nxor edx, edx\nmov rax, 59",
        "mov ecx, 5\nxor eax, eax\ntop: add eax, 3\ndec ecx\njnz top\nmov rdi, rsp\nmov rsi, 0x100",
        "xor rax, rax\nmov rdx, -1\nmov esi, 0x10ff\npush rdx\nmov rdi, rsp\nadd rax, 1",
    ]
    START = ["0x1111111111111111", "0xa2a2a2a2a2a2a2a2", "0x3333333333333333",
             "0xc4c4c4c4c4c4c4c4", None, "0x5555555555555555", "0xe6e6e6e6e6e6e6e6",
             "0x7777777777777777"] + [f"0x{n:x}{n:x}{n:x}{n:x}{n:x}{n:x}{n:x}{n:x}" for n in
                                    range(0x18, 0x98, 0x10)]

    def result(self, folder, name, lines, destination):
        setup = [f"movabs {reg[0]}, {value}" for reg, value in zip(opbytes.GPRS, self.START) if value]
        source = "\n".join([".intel_syntax noprefix", ".text", f".globl {name}", f"{name}:",
                            "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
                            *setup, "mov rbp, rsp", *lines, f"mov rax, {destination}", "mov rsp, rbp",
                            "pop r15", "pop r14", "pop r13", "pop r12", "pop rbp", "pop rbx", "ret",
                            ".section .note.GNU-stack,\"\",@progbits", ""])
        obj, lib = Path(folder) / f"{name}.o", Path(folder) / f"{name}.so"
        subprocess.run(["as", "--64", "-o", obj, "-"], input=source, text=True, check=True)
        subprocess.run(["ld", "-shared", "-o", lib, obj], check=True)
        function = getattr(ctypes.CDLL(str(lib)), name)
        function.restype = ctypes.c_uint64
        return function()

    def test_forms_match_original(self):
        with tempfile.TemporaryDirectory() as folder:
            count = 0
            for instruction in self.CASES:
                index = opbytes.REGISTERS[instruction.split()[1].rstrip(",")][0]
                destination = opbytes.GPRS[index][0]
                forms = {}
                for bad in self.BAD:
                    for distinct in (False, True):
                        rows = opbytes.alternatives(instruction, 64, bad, distinct)
                        forms.update((tuple(lines), None) for lines, data, notes in rows[1:])
                self.assertTrue(forms, instruction)
                expected = self.result(folder, f"f{count}", [instruction], destination)
                for lines in forms:
                    count += 1
                    with self.subTest(instruction=instruction, form="; ".join(lines)):
                        self.assertEqual(self.result(folder, f"f{count}", lines, destination), expected)
                count += 1


    def test_rewritten_programs_match(self):
        """Rewrite whole programs and compare the registers and the string rdi points to."""
        asks = [(opbytes.NONE, True, None), (opbytes.NONE, False, 20), (frozenset({0, 0x48}), True, 40),
                (frozenset({0x48}), False, 30), (frozenset({0}), True, None)]
        with tempfile.TemporaryDirectory() as folder:
            count = 0
            for source in self.PROGRAMS:
                for bad, unique, limit in asks:
                    template, parts, forms, chosen = opbytes.rewrite(source, 64, bad, unique, limit)
                    rewritten = opbytes.fill(template, forms).splitlines()
                    for check in ("rax", "rsi", "rdx", "rcx", "qword ptr [rdi]"):
                        count += 1
                        with self.subTest(source=source, bad=sorted(bad), unique=unique, limit=limit,
                                          check=check):
                            self.assertEqual(
                                self.result(folder, f"p{count}", rewritten, check),
                                self.result(folder, f"q{count}", source.splitlines(), check))


class Rewrite(unittest.TestCase):
    EXECVE = ("mov rax, 0x68732f6e69622f\npush rax\nmov rdi, rsp\nxor esi, esi\nxor edx, edx\n"
              "mov rax, 59\nsyscall")

    def rewritten(self, source, bad=opbytes.NONE, unique=False, limit=None):
        template, parts, forms, chosen = opbytes.rewrite(source, 64, frozenset(bad), unique, limit)
        return opbytes.build(opbytes.fill(template, forms), 64, False)[0]

    def test_unique(self):
        data = self.rewritten(self.EXECVE, unique=True)
        self.assertEqual(len(set(data)), len(data))

    def test_unique_without_h_and_null(self):
        data = self.rewritten(self.EXECVE, bad={0, 0x48}, limit=40)
        self.assertNotIn(0, data)
        self.assertNotIn(0x48, data)
        self.assertLessEqual(len(data), 40)

    def test_size_limit(self):
        self.assertEqual(len(self.rewritten(self.EXECVE, limit=22)), 22)
        self.assertEqual(self.rewritten("mov rax, 59", limit=3).hex(" ").upper(), "6A 3B 58")

    def test_size_limit_keeps_what_fits(self):
        self.assertEqual(self.rewritten("mov rax, 59", limit=7).hex(" ").upper(), "48 C7 C0 3B 00 00 00")

    def test_labels_kept(self):
        data = self.rewritten("mov ecx, 5\ntop: mov eax, 1\ndec ecx\njnz top", limit=12)
        self.assertEqual(data.hex(" ").upper(), "B9 05 00 00 00 6A 01 58 FF C9 75 F9")

    def test_flags_read_later_are_kept(self):
        template, parts, forms, chosen = opbytes.rewrite("cmp eax, ebx\nmov ecx, 0x100\nje .+4\nnop",
                                                         64, opbytes.NONE, True, None)
        for row in chosen:
            self.assertFalse(opbytes.FLAG_NOTES & set(row[2]), row)

    def test_messages(self):
        self.assertIn("over the limit of 10; this is the shortest found", output(self.EXECVE, limit=10))
        self.assertIn("still repeated: 90 x2", output("nop; nop", unique=True))
        self.assertIn("no change needed", output("syscall", unique=True))


class Input(unittest.TestCase):
    def test_nasm_style(self):
        source = opbytes.normalize("section .text\nglobal _start\n_start:\n  xor eax, eax ; zero\n"
                                   "  mov qword [rdi], rax\n  push byte 0x3b\nmsg db '/bin', 0\n", True)
        self.assertEqual(opbytes.build(source, 64, False)[0].hex(" ").upper(),
                         "31 C0 48 89 07 6A 3B 2F 62 69 6E 00")

    def test_size_keyword_is_not_a_displacement(self):
        self.assertEqual(opbytes.build(opbytes.normalize("mov qword [rdi], rax", False), 64, False)[0],
                         bytes.fromhex("488907"))

    def test_python_string(self):
        source = opbytes.normalize("c = asm(f\'\'\'\n    xor edi, edi\n    ret\n\'\'\')\n", True)
        self.assertEqual(opbytes.build(source, 64, False)[0], bytes.fromhex("31ffc3"))

    def test_bad_byte_names(self):
        self.assertEqual(opbytes.byteset("H,00,newline"), {0x48, 0, 0x0A})
        self.assertEqual(opbytes.byteset("0x0a space"), {0x0A, 0x20})

    @unittest.skipUnless(platform.system() == "Linux", "uses a pseudo-terminal")
    def test_paste_at_prompt(self):
        import os
        import pty
        import select
        import time
        pid, fd = pty.fork()
        if pid == 0:
            try:
                os.execv(sys.executable, [sys.executable, "-I", str(ROOT / "opbytes")])
            finally:
                os._exit(127)
        out = b""

        def drain(seconds):
            nonlocal out
            end = time.time() + seconds
            while time.time() < end:
                if select.select([fd], [], [], 0.05)[0]:
                    try:
                        out += os.read(fd, 4096)
                    except OSError:
                        return
        drain(1)
        os.write(fd, b"xor edi, edi\n    mov rax, 0x10\n    ret\n")
        drain(1.5)
        os.write(fd, b"\x1b[200~push rax\n    pop rdi\x1b[201~\n")
        drain(1.5)
        os.write(fd, b"quit\n")
        drain(0.5)
        os.waitpid(pid, 0)
        text = out.decode(errors="replace")
        self.assertIn("31 FF 48 C7 C0 10 00 00 00 C3  (10 bytes)", text)
        self.assertIn("50 5F  (2 bytes)", text)


if __name__ == "__main__":
    unittest.main()
