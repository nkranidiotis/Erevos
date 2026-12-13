"""Syntax colors for the read-only decompiler panel."""
import re
from PyQt6.QtGui import QSyntaxHighlighter, QColor

_PARTS = re.compile(
    r'(?P<note>/\*.*?\*/)|(?P<string>"[^"]*")|'
    r'(?P<keyword>\b(?:if|else|while|do|switch|case|default|break|struct|enum|union|class|public|return|goto|asm)\b)|'
    r'(?P<type>\b(?:u?int(?:8|16|32|64)_t|uintptr_t|bool|const|Child_\w+|Record_\d+|void)\b)|'
    r'(?P<call>\b\w+(?=\())|(?P<number>\b(?:0x[\da-fA-F]+|\d+)\b)|'
    r'(?P<var>\b(?:arg\d+|field_\w+|local_\w+|home_\w+|stack_\w+|result|v_\w+)\b)'
)
_COLORS = dict(note="#8fa9ac", string="#edbe8b", keyword="#d7afff", type="#81d8cb",
               call="#f4cf90", number="#9fcaff", var="#cbe7f6")


class CodeStyle(QSyntaxHighlighter):
    def highlightBlock(self, text):
        for match in _PARTS.finditer(text):
            self.setFormat(match.start(), len(match[0]), QColor(_COLORS[match.lastgroup]))

