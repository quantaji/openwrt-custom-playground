# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=nss-firmware
PKG_VERSION:=11.4.0.5.6
PKG_RELEASE:=1

# The archive is named .tar.bz2 but is compressed with xz: tar finds out.
PKG_SOURCE:=BIN-NSS.HK.11.4.0.5-6-R.tar.bz2
PKG_SOURCE_URL:=https://github.com/qosmio/qca-sdk-nss-fw/raw/e4726900138b3e77fbbeaa32e58aa40a66d6b01a/QCA_Networking_2021.SPF_11.4/CS/IPQ8074.ATH.11.4
PKG_HASH:=a34c67fb53082454d3510cd3663f745146a11805dce9393952b8a14642c70cb8

PKG_FLAGS:=nonshared

include $(INCLUDE_DIR)/package.mk

define Package/nss-firmware-ipq807x
  SECTION:=firmware
  CATEGORY:=Firmware
  TITLE:=NSS firmware for IPQ807x
  DEPENDS:=@TARGET_qualcommax_ipq807x
endef

define Package/nss-firmware-ipq807x/description
  The firmware of the two NSS (network subsystem) cores of IPQ807x,
  release 11.4.0.5-6, retail profile, under the names the device tree
  gives the cores.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(TAR) -C $(PKG_BUILD_DIR) --strip-components=1 -xf $(DL_DIR)/$(PKG_SOURCE)
endef

define Build/Compile
endef

define Package/nss-firmware-ipq807x/install
	$(INSTALL_DIR) $(1)/lib/firmware
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/retail_router0.bin \
		$(1)/lib/firmware/qca-nss0.bin
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/retail_router1.bin \
		$(1)/lib/firmware/qca-nss1.bin
endef

$(eval $(call BuildPackage,nss-firmware-ipq807x))
