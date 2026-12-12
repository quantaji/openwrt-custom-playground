# SPDX-License-Identifier: GPL-2.0-only

define KernelPackage/ipq807x-eth
  SUBMENU:=$(NETWORK_DEVICES_MENU)
  TITLE:=Qualcomm IPQ807x Ethernet driver (PPE and EDMA)
  DEPENDS:=@TARGET_qualcommax_ipq807x
  KCONFIG:=CONFIG_QCOM_IPQ807X_ETH
  FILES:=$(LINUX_DIR)/drivers/net/ethernet/qualcomm/ipq807x/ipq807x-eth.ko
  AUTOLOAD:=$(call AutoLoad,18,ipq807x-eth,1)
endef

define KernelPackage/ipq807x-eth/description
  Ethernet driver for the Qualcomm IPQ807x SoCs. One driver manages the
  packet processing engine (PPE) and its Ethernet DMA (EDMA) and registers
  one network device per front-panel port.
endef

$(eval $(call KernelPackage,ipq807x-eth))

define KernelPackage/qcom-nss
  SUBMENU:=$(NETWORK_DEVICES_MENU)
  TITLE:=Qualcomm NSS firmware loader
  DEPENDS:=@TARGET_qualcommax_ipq807x +kmod-ipq807x-eth +nss-firmware-ipq807x
  KCONFIG:=CONFIG_QCOM_NSS
  FILES:=$(LINUX_DIR)/drivers/net/ethernet/qualcomm/nss/qcom-nss.ko
  AUTOLOAD:=$(call AutoLoad,19,qcom-nss)
endef

define KernelPackage/qcom-nss/description
  Loads the NSS firmware into the two packet processing cores of the
  Qualcomm IPQ807x SoCs and starts them. Each core runs its firmware once
  in a boot of the system.
endef

$(eval $(call KernelPackage,qcom-nss))
