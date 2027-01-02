#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright © 2027 The TokTok team
"""Split the analysis of amalgamation.cc between parallel CircleCI runs.

Every run compiles all the code, so we still check that the files are consistent.
Clang doesn't start analysing from functions in included files, so mark the
blocks of other runs as included. Clang still follows calls to those functions.
"""
import os
import re
from dataclasses import dataclass
from dataclasses import field

AMALGAMATION = "amalgamation.cc"
MIN_BLOCK_LINES = 100


@dataclass
class Block:
    """Some functions of one file."""

    file: str
    line: int
    code: list[str] = field(default_factory=list)


def read_blocks(path: str) -> tuple[list[str], list[Block]]:
    """Return the #includes at the start and the blocks after them."""
    includes: list[str] = []
    blocks: list[Block] = []
    code = includes
    ifs = 0
    with open(path, encoding="utf-8") as source:
        for line in source:
            if match := re.match(r'#line 1 "(.*)"', line):
                blocks.append(Block(match[1], 1))
                code = blocks[-1].code
                continue
            if (blocks and len(code) >= MIN_BLOCK_LINES and code[-1] == "}\n"
                    and ifs == 0):
                blocks.append(
                    Block(blocks[-1].file, blocks[-1].line + len(code)))
                code = blocks[-1].code
            if re.match(r" *# *if", line):
                ifs += 1
            elif re.match(r" *# *endif", line):
                ifs -= 1
            code.append(line)
    return includes, blocks


def main() -> None:
    run = int(os.getenv("CIRCLE_NODE_INDEX", "0"))
    runs = int(os.getenv("CIRCLE_NODE_TOTAL", "1"))
    includes, blocks = read_blocks(AMALGAMATION)
    with open(AMALGAMATION, "w", encoding="utf-8") as out:
        out.writelines(includes)
        for i, block in enumerate(blocks):
            # In preprocessor line markers, 1 means entering an included file,
            # and 2 means returning from an included file.
            included = i % runs != run
            out.write(
                f'# {block.line} "{block.file}"{" 1" if included else ""}\n')
            out.writelines(block.code)
            if included:
                out.write(f'# 1 "{AMALGAMATION}" 2\n')


if __name__ == "__main__":
    main()
