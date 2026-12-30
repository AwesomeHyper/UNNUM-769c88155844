# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 UNNUM-769c88155844 research contributors
#
# UNNUM-769c88155844 Android arm64 tracefs synthetic-event OOB write research tools.
# Usage: make [target]

ifeq ($(origin CC),default)
CC := aarch64-linux-android-clang
endif
CFLAGS     ?= -O2 -Wall -Wextra -fPIE -fstack-protector-strong
LDFLAGS    ?= -pie
OUTDIR     ?= bin
DEVICE_DIR ?= /data/local/tmp
ADB        ?= adb

TOOLS := probe769c calib769c2 stage4a_769c lpe769c b3_769c fullpage769c b3_victim b3_child oracle_rot diag_task diag_keys kpfscan \
         probe_fault_events probe_hist_kfree fast769c fast769c_helper
BINS  := $(addprefix $(OUTDIR)/,$(TOOLS))

.PHONY: all push clean help

all: $(BINS)

$(OUTDIR):
	mkdir -p $(OUTDIR)

$(OUTDIR)/%: tools/%.c | $(OUTDIR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

# include-file dependencies (gate / batch-read / UMH / embedded symbol table)
$(OUTDIR)/fullpage769c: tools/ksu_gate.inc tools/ksu_umh.inc tools/kread_batch.inc tools/ksu_syms_link.inc
$(OUTDIR)/b3_769c: tools/ksu_gate.inc tools/ksu_syms_link.inc
$(OUTDIR)/lpe769c: tools/ksu_gate.inc tools/ksu_syms_link.inc
$(OUTDIR)/fast769c: tools/ksu_syms_link_kg5_223.inc
$(OUTDIR)/fast769c_helper: tools/ksu_syms_link_kg5_223.inc

push: all
	@for t in $(TOOLS); do \
		$(ADB) push $(OUTDIR)/$$t $(DEVICE_DIR)/$$t && \
		$(ADB) shell chmod 755 $(DEVICE_DIR)/$$t || exit 1; \
	done

clean:
	rm -rf $(OUTDIR)

help:
	@echo "Targets:"
	@echo "  all     build all tools into $(OUTDIR)/"
	@echo "  push    push all tools to $(DEVICE_DIR) via adb"
	@echo "  clean   remove $(OUTDIR)/"
