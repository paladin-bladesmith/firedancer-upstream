$(call add-hdrs,fd_solcap_proto.h fd_solcap_writer.h)
ifdef FD_HAS_INT128
ifdef FD_HAS_HOSTED
$(call add-objs,fd_solcap_writer fd_solcap.pb,fd_flamenco)
else
$(call add-objs,fd_solcap_writer_stub,fd_flamenco)
endif
endif
