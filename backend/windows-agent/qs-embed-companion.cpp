// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

// Compiled only into vitrine-quicksupport.exe: the companion's work loop, elevation and
// --install-service handling run inside the single QuickSupport program.
#define VITRINE_QS_EMBEDDED 1
#define wWinMain vitrineQsCompanionMain
#include "vitrine-companion.cpp"
