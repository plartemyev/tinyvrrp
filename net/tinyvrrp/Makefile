# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=tinyvrrp
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_SOURCE:=tinyvrrp-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=https://github.com/plartemyev/tinyvrrp/releases/download/v$(PKG_VERSION)
PKG_HASH:=0eaba4089580b4b35f413bc3370b9c3198d60ac82c9af476710da887c5fc286a
PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=Pavel Artemev <a@pavel.bz>

include $(INCLUDE_DIR)/package.mk

define Package/tinyvrrp
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Tiny VRRPv3 IPv4 speaker
endef

define Package/tinyvrrp/description
  Minimal VRRPv3 IPv4 speaker for resource-constrained routers.
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) $(TARGET_CPPFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		tinyvrrpd
endef

define Package/tinyvrrp/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/tinyvrrpd $(1)/usr/sbin/tinyvrrpd
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/tinyvrrpd.init $(1)/etc/init.d/tinyvrrpd
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/tinyvrrp.config $(1)/etc/config/tinyvrrp
	$(INSTALL_DIR) $(1)/usr/share/tinyvrrp
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/examples/notify-dhcp.sh \
		$(1)/usr/share/tinyvrrp/notify.sh
endef

$(eval $(call BuildPackage,tinyvrrp))
