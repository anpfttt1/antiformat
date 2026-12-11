# SPDX-License-Identifier: GPL-2.0
#
# antiformat - 分区写保护
#
# 本文件位于 security/antiformat/Makefile

obj-$(CONFIG_AF_GUARD) += antiformat.o

antiformat-y := af_lsm.o af_policy.o af_sysfs.o
antiformat-$(CONFIG_AF_BLOCK_BIO) += af_blk.o

ccflags-y += -I$(srctree)/security/antiformat
ccflags-y += -Wno-unused-function -Wno-unused-parameter