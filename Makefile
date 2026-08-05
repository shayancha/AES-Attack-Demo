CC     = gcc
CC_DIR = /CacheControl
CFLAGS = -O2 -std=gnu99 -Wall -Wextra -D_GNU_SOURCE \
         -I. -I$(CC_DIR) -I$(CC_DIR)/utils -I$(CC_DIR)/evsets -I$(CC_DIR)/evsets/list -I$(CC_DIR)/thresholds \
         -include attack_config.h

SRCS = attack.c \
       victim.c \
       aes_tables.c \
       $(CC_DIR)/thresholds/thresholds.c \
       $(CC_DIR)/utils/cache_utils.c \
       $(CC_DIR)/utils/memory_utils.c \
       $(CC_DIR)/utils/misc_utils.c \
       $(CC_DIR)/evsets/evset_construct.c \
       $(CC_DIR)/evsets/ps_evset_inc.c \
       $(CC_DIR)/evsets/list/list_utils.c \
       $(CC_DIR)/evsets/list/list_traverse.c

TARGET = aes_attack

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(TARGET) traces.csv

.PHONY: all clean
