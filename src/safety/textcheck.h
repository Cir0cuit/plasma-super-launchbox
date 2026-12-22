// SPDX-License-Identifier: GPL-2.0-or-later
//
// Text that shows as written: what the password dialog of an approval shows and what an approval
// records. Plain C++20, no Qt; used by the root helper and by core (CommandBuilder leaves such
// characters out of the approval's name before the helper sees it).
//
// Hidden characters are those that change how a text looks without showing themselves: the C0
// and C1 control characters and DEL, the line and paragraph separators U+2028/U+2029, and every
// format character (Unicode general category Cf, Unicode 16): the soft hyphen U+00AD, the
// bidirectional controls (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069), the zero-width
// characters (U+200B–U+200D, U+2060, U+FEFF), the invisible operators (U+2061–U+2064), the
// deprecated format characters (U+206A–U+206F), the interlinear annotation characters
// (U+FFF9–U+FFFB), the language tags (U+E0001, U+E0020–U+E007F) and the other Cf code points of
// Arabic, Syriac, Mongolian, Kaithi, Egyptian hieroglyphs, shorthand and musical notation.
// U+2065 (unassigned, inside the bidirectional block) counts as hidden too.

#pragma once

#include <string>
#include <string_view>

namespace slbsafety
{
/// True for a code point listed above.
bool hiddenCharacter(char32_t c);
/// Valid UTF-8 (no overlong form, no surrogate, nothing above U+10FFFF) without a hidden character.
bool shownAsWritten(std::string_view s);
/// True when `s` has a character that breaks or reorders the line it is shown in: a C0 or C1 control
/// character or DEL (line breaks and escapes among them), U+2028, U+2029, or a bidirectional control
/// (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069). The narrower test for the program and
/// the item file of an ordinary administrator start, which a password dialog and the log show in
/// one line: joiners and the other format characters pass (file names with emoji or in scripts
/// that need them are common), and so do bytes that are not UTF-8.
bool breaksOrReordersLine(std::string_view s);
/// `s` for one line of a terminal: every character breaksOrReordersLine() names (escapes, line
/// breaks and the C1 controls in their UTF-8 form among them) and every byte that is not part of
/// valid UTF-8 (a lone 0x9b is an escape for some terminals) is replaced by '?'.
std::string onOneLine(std::string_view s);
}
