/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef GPU_UNLOCK_RECIPES_H
#define GPU_UNLOCK_RECIPES_H
#include "prep_610.h"

/* optional: the payload writes it, but the readback legitimately may not
 * change (FBPA PLM on AD10x). Others must read back the written value. */
struct gu_reg_write { u32 addr, value; bool optional; };
struct gu_write_table { const struct gu_reg_write *entries; size_t count; };
struct gu_family_writes {
	const char *name;
	/* Baked: the payload performs every privileged write in one launch and
	 * the table only verifies the readback. Otherwise each entry is written
	 * by its own payload launch with the address/value patched in. */
	bool baked;
	struct gu_write_table privileged, host;
};
enum gu_fw_slot { GU_SLOT_GA100 = 0, GU_SLOT_GA10X, GU_SLOT_AD10X };
struct gu_card {
	u16 device;
	u32 chip; /* PMC_BOOT_0 architecture + implementation */
	u8 slot; /* shared firmware family this card launches */
	const struct gu_family_writes *writes;
};
#define GU_WRITE_TABLE(t) { .entries = (t), .count = sizeof(t) / sizeof((t)[0]) }

const struct gu_card *gu_card_find(u16 device);
#endif
