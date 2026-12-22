FROM plm-tusd-enc:latest
USER root
RUN mkdir -p /srv/tusd-hooks /opt/plmsec/hook /tmp && chmod 777 /tmp
COPY post-finish /srv/tusd-hooks/post-finish
COPY classes/com/mileworks/tusdhook/HookUpload.class /opt/plmsec/hook/com/mileworks/tusdhook/HookUpload.class
RUN chmod +x /srv/tusd-hooks/post-finish
USER tusd
CMD ["tusd", "-base-path", "/plm/files/", "-upload-dir", "/srv/tusd-data", \
     "-hooks-dir", "/srv/tusd-hooks", "-hooks-enabled-events", "post-finish"]
