// SPDX-License-Identifier: GPL-2.0-or-later
//
// Test fixture (elfload.h): a library linked with the soname "$ORIGIN.so", so a
// program linked against it gets the DT_NEEDED entry "$ORIGIN.so" (a token, no '/').

int slb_elfdst_answer(void);

int slb_elfdst_answer(void)
{
    return 42;
}
