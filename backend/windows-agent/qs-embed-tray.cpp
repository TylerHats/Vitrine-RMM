// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

// Compiled only into vitrine-quicksupport.exe: consent prompts, chat and notices from the
// tray code, without its notification-area icon.
#define VITRINE_QS_EMBEDDED 1
#define wWinMain vitrineQsTrayMain
#include "vitrine-tray.cpp"
