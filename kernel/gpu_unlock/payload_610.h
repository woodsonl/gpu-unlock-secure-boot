/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef GPU_UNLOCK_PAYLOAD_610_H
#define GPU_UNLOCK_PAYLOAD_610_H
#include "prep_610.h"
void gu_payload_fill(u8 *image, u32 address, u32 value);
/* AD10x four-write chain: fully baked, nothing is patched at runtime. */
void gu_payload_fill_ad10x(u8 *image);
#endif
