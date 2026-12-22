// SPDX-License-Identifier: GPL-2.0-or-later
//
// Test fixture (elfload.h): a program whose DT_NEEDED entry is "$ORIGIN.so". It
// exits with 42 when the loader found the library next to its folder.

int slb_elfdst_answer(void);

int main(void)
{
    return slb_elfdst_answer();
}
