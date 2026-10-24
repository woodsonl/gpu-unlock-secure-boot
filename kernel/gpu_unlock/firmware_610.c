// SPDX-License-Identifier: GPL-2.0-only
/* Firmware format validation and immutable assets for one coordination round. */
#include <linux/firmware.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/slab.h>
#include <crypto/sha2.h>

#include "diagnostic.h"
#include "firmware_610.h"
#include "recipes.h"

#define BOOTER_MAGIC 0x314c5442u
#define SEC2_BOOTER_FILE "gpu-unlock/610.43.03/booter_load_ga100.bin"
#define GSP_FILE "gpu-unlock/610.43.03/gsp_ga10x.bin"
#define GSP_BOOT_FILE "gpu-unlock/610.43.03/gsp_boot_ga102.bin"
#define GSP_BOOT_DESC_FILE "gpu-unlock/610.43.03/gsp_boot_desc_ga102.bin"

#define GSP_GA100_FILE "gpu-unlock/610.43.03/gsp_tu10x.bin"
#define BOOT_GA100_FILE "gpu-unlock/610.43.03/gsp_boot_ga100.bin"
#define BOOT_DESC_GA100_FILE "gpu-unlock/610.43.03/gsp_boot_desc_ga100.bin"
#define FALCON_LOADER_FILE "gpu-unlock/610.43.03/falcon_loader.bin"
#define SEC2_BOOTER_AD10X_FILE "gpu-unlock/610.43.03/booter_load_ad102.bin"
#define GSP_BOOT_AD10X_FILE "gpu-unlock/610.43.03/gsp_boot_ad102.bin"
#define GSP_BOOT_DESC_AD10X_FILE "gpu-unlock/610.43.03/gsp_boot_desc_ad102.bin"

/* Pinned signed GA100 Booter geometry; the GA100 image also launches GA10x. */
static const struct gpu_unlock_booter_hdr ga100_booter_hdr = {
	.os_code_off = 0, .os_code_size = 256,
	.os_data_off = 34560, .os_data_size = 25600,
	.num_apps = 1, .app_code_off = 256, .app_code_size = 34304,
	.app_data_off = 256, .app_data_size = 0, .patch_loc = 35072,
	.ucode_id = 3, .engine_id = 1, .num_sigs = 1, .sig_bytes = 384,
};
/* Pinned signed AD102 Booter geometry, 610.43.03. */
static const struct gpu_unlock_booter_hdr ad10x_booter_hdr = {
	.os_code_off = 0, .os_code_size = 256,
	.os_data_off = 32256, .os_data_size = 24576,
	.num_apps = 1, .app_code_off = 256, .app_code_size = 32000,
	.app_data_off = 256, .app_data_size = 0, .patch_loc = 32272,
	.ucode_id = 3, .engine_id = 1, .num_sigs = 2, .sig_bytes = 768,
};
static const struct gpu_unlock_610_fw_desc ga100_load = {
	.gsp = GSP_GA100_FILE, .boot = BOOT_GA100_FILE, .desc = BOOT_DESC_GA100_FILE,
	.signature_section = ".fwsignature_ga100", .boot_size = 4096,
	.booter = SEC2_BOOTER_FILE, .booter_hdr = &ga100_booter_hdr,
	.booter_image_size = GU_BOOTER_IMAGE_SIZE, .payload_size = GU_PAYLOAD_SIZE,
	.slot = GU_SLOT_GA100, .direct = true,
};
static const struct gpu_unlock_610_fw_desc ga10x_load = {
	.gsp = GSP_FILE, .boot = GSP_BOOT_FILE, .desc = GSP_BOOT_DESC_FILE,
	.signature_section = ".fwsignature_ga10x", .boot_size = 24576,
	.booter = SEC2_BOOTER_FILE, .booter_hdr = &ga100_booter_hdr,
	.booter_image_size = GU_BOOTER_IMAGE_SIZE, .payload_size = GU_PAYLOAD_SIZE,
	.slot = GU_SLOT_GA10X, .direct = false,
};
static const struct gpu_unlock_610_fw_desc ad10x_load = {
	.gsp = GSP_FILE, .boot = GSP_BOOT_AD10X_FILE, .desc = GSP_BOOT_DESC_AD10X_FILE,
	.signature_section = ".fwsignature_ga10x", .boot_size = 36864,
	.booter = SEC2_BOOTER_AD10X_FILE, .booter_hdr = &ad10x_booter_hdr,
	.booter_image_size = GU_BOOTER_IMAGE_SIZE_AD10X,
	.payload_size = GU_PAYLOAD_SIZE_AD10X,
	.slot = GU_SLOT_AD10X, .direct = false,
};

const struct gpu_unlock_610_fw_desc *
gpu_unlock_610_select_firmware(const struct gu_card *recipe)
{
	if (!recipe)
		return NULL;
	switch (recipe->slot) {
	case GU_SLOT_GA100:
		return &ga100_load;
	case GU_SLOT_AD10X:
		return &ad10x_load;
	default:
		return &ga10x_load;
	}
}

/* CONFIG_FW_CACHE attaches name records to devres even though this is not
 * devm_request_firmware(). release_firmware() does not remove them, and
 * really_probe() refuses a device with any existing devres. Scope each
 * synchronous request so only its cache records are released; the returned
 * firmware remains owned by the caller.
 */
static int request_scoped(struct device *dev, const struct firmware **fw, const char *name)
{
	void *group;
	int ret, released;

	group = devres_open_group(dev, NULL, GFP_KERNEL);
	if (!group) {
		dev_err(dev, "asset request failed: %s error=%d\n", name, -ENOMEM);
		return -ENOMEM;
	}
	dev_dbg(dev, "asset request: %s\n", name);
	ret = request_firmware(fw, name, dev);
	released = devres_release_group(dev, group);
	if (ret)
		dev_err(dev, "asset request failed: %s error=%d\n", name, ret);
	dev_dbg(dev, "asset result: %s error=%d bytes=%zu\n",
		name, ret, ret ? (size_t)0 : (*fw)->size);
	if (!ret) {
		u8 digest[SHA256_DIGEST_SIZE];
		sha256((*fw)->data, (*fw)->size, digest);
		dev_dbg(dev, "asset identity: %s sha256=%*phN\n",
			 name, SHA256_DIGEST_SIZE, digest);
	}
	dev_dbg(dev, "asset cache cleanup: %s devres_released=%d\n", name, released);
	return ret;
}

static int validate_booter(const struct gpu_unlock_610_fw_desc *load,
			   const struct firmware *fw, struct gpu_unlock_booter_hdr *out)
{
	const struct gpu_unlock_booter_hdr *pinned = load->booter_hdr;
	const u8 *data;
	u32 magic, version, image_size, sig_bytes;
	struct gpu_unlock_booter_hdr hdr;

	data = fw->data;
	if (fw->size < 72)
		return GU_DIAG(-EINVAL);
	memcpy(&magic, data, sizeof(magic));
	memcpy(&version, data + 4, sizeof(version));
	if (magic != BOOTER_MAGIC || version != 1)
		return GU_DIAG(-EINVAL);
	memcpy(&hdr, data + 8, sizeof(hdr));
	memcpy(&image_size, data + 8 + sizeof(hdr), sizeof(image_size));
	memcpy(&sig_bytes, data + 12 + sizeof(hdr), sizeof(sig_bytes));
	if (!hdr.ucode_id || hdr.num_apps != 1 || sig_bytes != hdr.sig_bytes ||
	    image_size != load->booter_image_size ||
	    fw->size != 72u + image_size + sig_bytes ||
	    sig_bytes != pinned->num_sigs * GU_BOOTER_SIG_TOTAL ||
	    memcmp(&hdr, pinned, sizeof(hdr)))
		return GU_DIAG(-EINVAL);
	*out = hdr;
	return 0;
}

static void release_family(struct gpu_unlock_610_firmware *assets)
{
	release_firmware(assets->boot);
	release_firmware(assets->gsp);
	release_firmware(assets->booter);
	memset(assets, 0, sizeof(*assets));
}

static int prepare_family(struct pci_dev *pdev, struct gpu_unlock_610_firmware *assets,
			  const struct gpu_unlock_610_fw_desc *load)
{
	const struct firmware *desc = NULL;
	int ret;

	ret = request_scoped(&pdev->dev, &assets->gsp, load->gsp);
	if (ret)
		return ret;
	ret = gpu_unlock_elf_section(assets->gsp->data, assets->gsp->size,
				    ".fwimage", &assets->image_span);
	if (ret)
		return ret;
	ret = gpu_unlock_elf_section(assets->gsp->data, assets->gsp->size,
				    load->signature_section, &assets->sig_span);
	if (ret)
		return ret;
	if (!assets->image_span.size || assets->image_span.size > 128ull << 20 ||
	    assets->sig_span.size != 4096)
		return -EINVAL;
	ret = gpu_unlock_radix_plan(assets->image_span.size, &assets->radix);
	if (ret)
		return ret;
	ret = request_scoped(&pdev->dev, &assets->boot, load->boot);
	if (ret)
		return ret;
	if (assets->boot->size != load->boot_size)
		return -EINVAL;
	ret = request_scoped(&pdev->dev, &desc, load->desc);
	if (ret)
		return ret;
	ret = gpu_unlock_boot_desc_parse(desc->data, desc->size,
					assets->boot->size, &assets->boot_desc);
	dev_dbg(&pdev->dev, "asset geometry: image=%llu signature=%llu boot=%u code=%#x data=%#x manifest=%#x parse=%d\n",
		(unsigned long long)assets->image_span.size, (unsigned long long)assets->sig_span.size,
		assets->boot_desc.image_size, assets->boot_desc.code_offset,
		assets->boot_desc.data_offset, assets->boot_desc.manifest_offset, ret);
	release_firmware(desc);
	if (ret)
		return ret;
	ret = request_scoped(&pdev->dev, &assets->booter, load->booter);
	if (ret)
		return ret;
	return validate_booter(load, assets->booter, &assets->booter_hdr);
}

int gpu_unlock_610_load_shared(const struct gu_device *device, struct gpu_unlock_610_shared *shared)
{
	struct pci_dev *pdev = device->pdev;
	const struct gpu_unlock_610_fw_desc *load = device->firmware;
	struct gpu_unlock_610_firmware *assets;
	const struct firmware *loader = NULL;
	int ret;

	if (!device->recipe || !load)
		return -ENODEV;
	assets = &shared->families[load->slot];
	if (assets->prepared)
		return assets->error;
	ret = prepare_family(pdev, assets, load);
	if (ret)
		goto out;
	if (load->direct && !shared->loader) {
		ret = request_scoped(&pdev->dev, &loader, FALCON_LOADER_FILE);
		if (ret)
			goto out;
		if (loader->size != 768) {
			dev_err(&pdev->dev, "invalid generic Falcon loader: bytes=%zu\n", loader->size);
			release_firmware(loader);
			ret = -EINVAL;
			goto out;
		}
		shared->loader = loader;
	}
out:
	if (ret)
		release_family(assets);
	assets->error = ret;
	assets->prepared = true;
	return ret;
}

void gpu_unlock_610_release_shared(struct gpu_unlock_610_shared *shared)
{
	release_family(&shared->families[GU_SLOT_GA100]);
	release_family(&shared->families[GU_SLOT_GA10X]);
	release_family(&shared->families[GU_SLOT_AD10X]);
	release_firmware(shared->loader);
	memset(shared, 0, sizeof(*shared));
}

MODULE_FIRMWARE(SEC2_BOOTER_FILE);
MODULE_FIRMWARE(SEC2_BOOTER_AD10X_FILE);
MODULE_FIRMWARE(FALCON_LOADER_FILE);
MODULE_FIRMWARE(GSP_FILE);
MODULE_FIRMWARE(GSP_BOOT_FILE);
MODULE_FIRMWARE(GSP_BOOT_DESC_FILE);
MODULE_FIRMWARE(GSP_BOOT_AD10X_FILE);
MODULE_FIRMWARE(GSP_BOOT_DESC_AD10X_FILE);
MODULE_FIRMWARE(GSP_GA100_FILE);
MODULE_FIRMWARE(BOOT_GA100_FILE);
MODULE_FIRMWARE(BOOT_DESC_GA100_FILE);
