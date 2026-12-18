# Copyright 2026 The Kuicksilver Authors
# SPDX-License-Identifier: Apache-2.0
"""The classes.jar of one Android AAR against its Kotlin module index (called by tools/check/aar-kotlin-module.sh).

Usage: aar-kotlin-module.py <classes.jar> <index entry, META-INF/<name>.kotlin_module>
       aar-kotlin-module.py --union <jar>   every META-INF/*.kotlin_module of the jar as one index, no bytecode level
         check (a jar that merges several Kotlin modules: the negative controls run it on kotlin-stdlib when Gradle's
         cache has it, a check against what the real compiler writes)

- The index parses as Kotlin's module mapping: a binary version (a count, then that many integers; from 1.4 a flags
  integer), then a JvmModuleProtoBuf.Module message read field by field to its end (wire types, lengths, UTF-8 strings;
  each PackageParts with its package name).
- Every facade of the jar is named in it under its package. A facade is a class whose @kotlin.Metadata kind (k) is 2 (a
  file facade, `@file:JvmName` ones included), 4 (a multifile facade) or 5 (a part of a multifile facade); its package is
  the Metadata's `pn` when given (a @JvmPackageName file), else the class's own. PackageParts (Module fields 1 and 2;
  field 16, optional_annotation_class, holds ProtoBuf.Class messages and is skipped) records kinds 2 and 5 in
  short_class_name (field 2), kind 4 in multifile_facade_short_name (field 4). A file or part under a @JvmPackageName
  package is in class_with_jvm_package_name_short_name (field 5), its JVM package in jvm_package_name (Module field 3) by
  the index in class_with_jvm_package_name_package_id (field 6; a list shorter than the names repeats its last index), its
  multifile facade, if any, in multifile_facade_short_name by class_with_jvm_package_name_multifile_facade_short_name_id
  (field 7, index plus one, 0 for none); such a facade is in the part's JVM package.
- No class is newer than JVM 17 bytecode (major 61).

Exit status: 0 when the jar passes; 1 with the findings listed; 2 when the jar or a class file cannot be read.
"""

import struct
import sys
import zipfile

JVM17 = 61


class Malformed(ValueError):
    pass


def varint(data, i):
    out, shift = 0, 0
    while True:
        if i >= len(data):
            raise Malformed("a varint runs past the end")
        b = data[i]
        i += 1
        out |= (b & 0x7F) << shift
        if not b & 0x80:
            return out, i
        shift += 7
        if shift > 63:
            raise Malformed("a varint longer than 10 bytes")


def fields(data):
    """(field number, wire type, value) of a protobuf message, every byte accounted for."""
    i, out = 0, []
    while i < len(data):
        key, i = varint(data, i)
        num, wt = key >> 3, key & 7
        if num == 0:
            raise Malformed("field number 0")
        if wt == 0:
            v, i = varint(data, i)
        elif wt == 1:
            if i + 8 > len(data):
                raise Malformed("a fixed64 runs past the end")
            v, i = data[i:i + 8], i + 8
        elif wt == 2:
            ln, i = varint(data, i)
            if i + ln > len(data):
                raise Malformed(f"field {num}: a length of {ln} runs past the end")
            v, i = data[i:i + ln], i + ln
        elif wt == 5:
            if i + 4 > len(data):
                raise Malformed("a fixed32 runs past the end")
            v, i = data[i:i + 4], i + 4
        else:
            raise Malformed(f"field {num}: wire type {wt}")
        out.append((num, wt, v))
    return out


def text(num, wt, v):
    if wt != 2:
        raise Malformed(f"field {num}: a string with wire type {wt}")
    try:
        return v.decode("utf-8")
    except UnicodeDecodeError:
        raise Malformed(f"field {num}: not UTF-8") from None


def packed(num, wt, v):
    if wt == 0:
        return [v]
    if wt != 2:
        raise Malformed(f"field {num}: packed integers with wire type {wt}")
    out, i = [], 0
    while i < len(v):
        x, i = varint(v, i)
        out.append(x)
    return out


def parse_index(data):
    """{package: {"parts": {...}, "facades": {...}}} and {(jvm package, short name)} of a .kotlin_module file."""
    if len(data) < 4:
        raise Malformed("no binary version")
    n = struct.unpack_from(">i", data, 0)[0]
    if not 1 <= n <= 16 or len(data) < 4 + 4 * n:
        raise Malformed(f"a binary version of {n} integers")
    version = struct.unpack_from(f">{n}i", data, 4)
    i = 4 + 4 * n
    if version[:2] >= (1, 4):
        if len(data) < i + 4:
            raise Malformed("no flags after the binary version")
        i += 4
    packages, jvm_named, jvm_packages = {}, [], []
    for num, wt, v in fields(data[i:]):
        if num == 3:
            jvm_packages.append(text(num, wt, v))
        elif num in (1, 2):
            if wt != 2:
                raise Malformed(f"Module field {num}: wire type {wt}")
            pkg, shorts, facades, named, ids, fids = None, [], [], [], [], []
            for pn, pwt, pv in fields(v):
                if pn == 1:
                    pkg = text(pn, pwt, pv)
                elif pn == 2:
                    shorts.append(text(pn, pwt, pv))
                elif pn == 4:
                    facades.append(text(pn, pwt, pv))
                elif pn == 5:
                    named.append(text(pn, pwt, pv))
                elif pn == 6:
                    ids.extend(packed(pn, pwt, pv))
                elif pn == 7:
                    fids.extend(packed(pn, pwt, pv))
                elif pn == 3:
                    packed(pn, pwt, pv)
            if pkg is None:
                raise Malformed(f"Module field {num}: a PackageParts without its package_fq_name")
            if num == 1:
                e = packages.setdefault(pkg, {"parts": set(), "facades": set()})
                e["parts"].update(shorts)
                e["facades"].update(facades)
                jvm_named.append((named, ids, fids, facades))
    jvm, jvm_facades = set(), set()
    for named, ids, fids, facades in jvm_named:
        for k, short in enumerate(named):
            if not ids:
                break
            pid = ids[min(k, len(ids) - 1)]
            if pid >= len(jvm_packages):
                raise Malformed(f"class_with_jvm_package_name_package_id {pid}: no such jvm_package_name")
            jvm.add((jvm_packages[pid], short))
            fid = fids[k] if k < len(fids) else 0
            if 0 < fid <= len(facades):
                jvm_facades.add((jvm_packages[pid], facades[fid - 1]))
    return packages, jvm, jvm_facades


def parse_class(data):
    """(internal name, major version, Metadata kind or None, Metadata pn or None) of a class file."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        raise ValueError("not a class file")
    major = struct.unpack_from(">H", data, 6)[0]
    n = struct.unpack_from(">H", data, 8)[0]
    pool, i, k = [None] * n, 10, 1
    while k < n:
        tag = data[i]
        if tag == 1:
            ln = struct.unpack_from(">H", data, i + 1)[0]
            pool[k] = data[i + 3:i + 3 + ln]
            i += 3 + ln
        elif tag == 3:
            pool[k] = struct.unpack_from(">i", data, i + 1)[0]
            i += 5
        elif tag == 4:
            i += 5
        elif tag in (5, 6):
            i += 9
            k += 1
        elif tag in (7, 8, 16, 19, 20):
            pool[k] = ("ref", struct.unpack_from(">H", data, i + 1)[0])
            i += 3
        elif tag in (9, 10, 11, 12, 17, 18):
            i += 5
        elif tag == 15:
            i += 4
        else:
            raise ValueError(f"constant pool tag {tag}")
        k += 1
    _, this, _ = struct.unpack_from(">HHH", data, i)
    name = pool[pool[this][1]].decode()
    i += 6
    i += 2 + 2 * struct.unpack_from(">H", data, i)[0]

    for _ in range(2):  # fields, then methods: access, name, descriptor, then their attributes
        cnt = struct.unpack_from(">H", data, i)[0]
        i += 2
        for _ in range(cnt):
            i += 6
            acnt = struct.unpack_from(">H", data, i)[0]
            i += 2
            for _ in range(acnt):
                i += 6 + struct.unpack_from(">I", data, i + 2)[0]
    kind, pn = None, None
    acnt = struct.unpack_from(">H", data, i)[0]
    i += 2
    for _ in range(acnt):
        aname, ln = struct.unpack_from(">HI", data, i)
        at = i + 6
        i += 6 + ln
        if pool[aname] != b"RuntimeVisibleAnnotations":
            continue
        j = at + 2
        for _ in range(struct.unpack_from(">H", data, at)[0]):
            atype, pairs = struct.unpack_from(">HH", data, j)
            j += 4
            for _ in range(pairs):
                ename = pool[struct.unpack_from(">H", data, j)[0]]
                j += 2
                if pool[atype] == b"Lkotlin/Metadata;" and ename == b"k" and chr(data[j]) == "I":
                    kind = pool[struct.unpack_from(">H", data, j + 1)[0]]
                if pool[atype] == b"Lkotlin/Metadata;" and ename == b"pn" and chr(data[j]) == "s":
                    pn = pool[struct.unpack_from(">H", data, j + 1)[0]].decode()
                j = skip_value(data, j)
            if pool[atype] == b"Lkotlin/Metadata;" and kind is None:
                kind = 1  # Metadata's default kind: a class
    return name, major, kind, pn


def skip_value(data, j):
    tag = chr(data[j])
    if tag in "BCDFIJSZsc":
        return j + 3
    if tag == "e":
        return j + 5
    if tag == "@":
        pairs = struct.unpack_from(">H", data, j + 3)[0]
        j += 5
        for _ in range(pairs):
            j = skip_value(data, j + 2)
        return j
    if tag == "[":
        n = struct.unpack_from(">H", data, j + 1)[0]
        j += 3
        for _ in range(n):
            j = skip_value(data, j)
        return j
    raise ValueError(f"annotation value tag {tag}")


def main(argv):
    union = len(argv) == 3 and argv[1] == "--union"
    if len(argv) != 3:
        print(__doc__.splitlines()[2], file=sys.stderr)
        return 2
    jar, entry = (argv[2], "META-INF/*.kotlin_module") if union else (argv[1], argv[2])
    findings, facades, newer = [], 0, []
    try:
        with zipfile.ZipFile(jar) as z:
            names = z.namelist()
            entries = [n for n in names if n.startswith("META-INF/") and n.endswith(".kotlin_module")] if union else [entry]
            if not entries or entries[0] not in names:
                meta = " ".join(n for n in names if n.startswith("META-INF/") and n != "META-INF/")
                print(f"classes.jar has no {entry} (META-INF: {meta})")
                return 1
            packages, jvm, jvm_facades = {}, set(), set()
            for ix in entries:
                raw = z.read(ix)
                if not raw:
                    print(f"{ix} is empty")
                    return 1
                try:
                    p, j, jf = parse_index(raw)
                except Malformed as e:
                    print(f"{ix} is not a Kotlin module mapping: {e}")
                    return 1
                for pkg, e in p.items():
                    t = packages.setdefault(pkg, {"parts": set(), "facades": set()})
                    t["parts"] |= e["parts"]
                    t["facades"] |= e["facades"]
                jvm |= j
                jvm_facades |= jf
            for n in names:
                if not n.endswith(".class"):
                    continue
                try:
                    name, major, kind, pn = parse_class(z.read(n))
                except (ValueError, struct.error, IndexError, TypeError, AttributeError, KeyError, RecursionError) as e:
                    print(f"{n}: a malformed class file ({type(e).__name__}: {e})")
                    return 2
                if major > JVM17 and not union:
                    newer.append(f"{n} (major {major})")
                if kind not in (2, 4, 5):
                    continue
                facades += 1
                jvm_pkg, _, short = name.rpartition("/")
                jvm_pkg = jvm_pkg.replace("/", ".")
                pkg = pn if pn else jvm_pkg
                e = packages.get(pkg)
                where = "multifile_facade_short_name" if kind == 4 else "short_class_name"
                if pkg != jvm_pkg and (jvm_pkg, short) in (jvm_facades if kind == 4 else jvm):
                    continue
                if e is None:
                    findings.append(f"{entry} has no package {pkg}, which the facade {name} (k={kind}) is in")
                elif short not in e["facades" if kind == 4 else "parts"]:
                    findings.append(f"{entry} does not name the facade {name} (k={kind}) in {pkg}'s {where}")
    except (OSError, zipfile.BadZipFile) as e:
        print(f"{jar}: not a readable jar ({e})")
        return 2
    if newer:
        findings.append(f"classes newer than JVM 17 (major {JVM17}): {' '.join(newer[:3])} ({len(newer)} in all)")
    for f in findings:
        print(f)
    if findings:
        return 1
    print(f"{entry} ({facades} facades)" + ("" if union else ", JVM 17 bytecode"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
