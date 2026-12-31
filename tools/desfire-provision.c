/*
 * Offline bench utility for NEW, personally owned DESFire cards only.
 * libfreefare 0.4.0, libnfc and OpenSSL. Does not format/delete applications,
 * does not guess non-factory keys, and never opens a lock.
 * Recovery file is written with mode 0600 before the first card mutation.
 */
#define _POSIX_C_SOURCE 200809L
#include <freefare.h>
#include <nfc/nfc.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

#define AID 0x484B01u
#define KEY_SETTINGS 0x09u
#define CHECK(expr, message) do { if ((expr) != 0) { fprintf(stderr, "%s\n", message); goto done; } } while (0)

static int uid_valid(const char *uid) {
    if (!uid || strlen(uid)!=14) return 0;
    for (size_t i=0;i<14;i++) if (!isxdigit((unsigned char)uid[i])) return 0;
    return 1;
}
static void hex(FILE *file, const uint8_t *bytes, size_t n) {
    for (size_t i=0;i<n;i++) fprintf(file,"%02X",bytes[i]);
}
static int flush_file(FILE *file) {
    return fflush(file)==0 && fsync(fileno(file))==0 ? 0 : -1;
}
static int phase(FILE *file, const char* text) {
    fprintf(file,"phase=%s\n",text);
    if(flush_file(file)!=0) {
        fputs("Recovery journal could not be updated; stop, keep card and file.\n",stderr);
        return -1;
    }
    return 0;
}
static int random_distinct(uint8_t keys[3][16]) {
    if (RAND_bytes(&keys[0][0],48)!=1) return -1;
    uint8_t zero[16]={0};
    for(size_t i=0;i<3;i++) {
        if(CRYPTO_memcmp(keys[i],zero,16)==0) return -1;
        for(size_t j=0;j<i;j++) if(CRYPTO_memcmp(keys[i],keys[j],16)==0)return -1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const int prepare=argc==4 && strcmp(argv[1],"--prepare")==0 && uid_valid(argv[2]);
    if (!(argc==2 && strcmp(argv[1],"--inspect")==0) && !prepare) {
        fprintf(stderr,"Usage: %s --inspect | --prepare EXPECTED_14_HEX_UID NEW_RECOVERY_FILE\n",argv[0]);
        return 2;
    }
    nfc_context *ctx=NULL; nfc_device *dev=NULL; MifareTag *tags=NULL, tag=NULL;
    MifareDESFireKey factory=NULL, zero_aes=NULL, picc=NULL, admin=NULL, access=NULL;
    MifareDESFireAID aid=NULL, *apps=NULL;
    FILE *journal=NULL; char *uid=NULL;
    uint8_t keys[3][16]={{0}}, zero[16]={0};
    size_t count=0; int rc=1, connected=0, mutated=0;
    nfc_init(&ctx);
    if(!ctx){fputs("libnfc initialization failed.\n",stderr);goto done;}
    nfc_connstring devices[8];
    if(nfc_list_devices(ctx,devices,8)!=1){fputs("Connect exactly one compatible NFC reader.\n",stderr);goto done;}
    dev=nfc_open(ctx,devices[0]);
    if(!dev){fputs("Cannot open reader.\n",stderr);goto done;}
    tags=freefare_get_tags(dev);
    if(!tags||!tags[0]||tags[1]||freefare_get_tag_type(tags[0])!=DESFIRE) {
        fputs("Present exactly one recognized DESFire card. No writes performed.\n",stderr);goto done;
    }
    tag=tags[0]; uid=freefare_get_tag_uid(tag);
    if(!uid_valid(uid)){fputs("Stable seven-byte UID required.\n",stderr);goto done;}
    CHECK(mifare_desfire_connect(tag),"Cannot connect to card");
    connected=1;
    struct mifare_desfire_version_info version;
    CHECK(mifare_desfire_get_version(tag,&version),"GetVersion failed");
    if(version.hardware.vendor_id!=0x04 || version.hardware.type!=0x01) {
        fputs("Not the expected DESFire version family.\n",stderr);goto done;
    }
    char version_uid[15];
    for(size_t i=0;i<7;i++)snprintf(version_uid+i*2,3,"%02X",version.uid[i]);
    if(strcasecmp(uid,version_uid)!=0){fputs("UID mismatch; no writes performed.\n",stderr);goto done;}
    printf("DESFire candidate UID: %s, HW %u.%u, SW %u.%u\n",uid,
           version.hardware.version_major,version.hardware.version_minor,
           version.software.version_major,version.software.version_minor);
    if(!prepare) { puts("Inspection only; this does not authenticate or personalize a card.");rc=0;goto done; }
    if(version.software.version_major < 2){fputs("EV2/EV3 required for the ESP authentication path. No writes performed.\n",stderr);goto done;}
    if(strcasecmp(uid,argv[2])!=0){fputs("Presented UID does not match chosen card.\n",stderr);goto done;}
    // One explicit factory-DES authentication only. Abort on any mismatch;
    // never try other keys or erase an existing card.
    factory=mifare_desfire_des_key_new_with_version(zero);
    if(!factory)goto done;
    CHECK(mifare_desfire_select_application(tag,NULL),"Cannot select PICC");
    CHECK(mifare_desfire_authenticate(tag,0,factory),"Factory DES master authentication failed; stop");
    CHECK(mifare_desfire_get_application_ids(tag,&apps,&count),"Cannot inspect application list");
    if(count!=0){fputs("Card already has applications; refusing to modify it.\n",stderr);goto done;}
    uint8_t settings=0,max_keys=0;
    CHECK(mifare_desfire_get_key_settings(tag,&settings,&max_keys),"Cannot inspect key settings");
    if((settings&1)==0){fputs("Card master key cannot be changed; refusing.\n",stderr);goto done;}
    printf("Owned, factory-key card %s has no applications. Type PREPARE to change its keys: ",uid);
    fflush(stdout);
    char confirm[32];
    if(!fgets(confirm,sizeof(confirm),stdin)||strcmp(confirm,"PREPARE\n")!=0){fputs("Cancelled.\n",stderr);goto done;}
    if(random_distinct(keys)!=0){fputs("Secure RNG failed.\n",stderr);goto done;}
    picc=mifare_desfire_aes_key_new(keys[0]);
    admin=mifare_desfire_aes_key_new(keys[1]);
    access=mifare_desfire_aes_key_new(keys[2]);
    zero_aes=mifare_desfire_aes_key_new(zero);
    aid=mifare_desfire_aid_new(AID);
    if(!picc||!admin||!access||!zero_aes||!aid)goto done;
    int fd=open(argv[3],O_WRONLY|O_CREAT|O_EXCL,0600);
    if(fd<0){perror("Cannot create new private recovery file");goto done;}
    journal=fdopen(fd,"w");
    if(!journal){close(fd);goto done;}
    fprintf(journal,"uid=%s\naid_on_wire=014B48\nkeyNo=1\npicc_admin=",uid);hex(journal,keys[0],16);
    fputs("\napp_admin=",journal);hex(journal,keys[1],16);
    fputs("\naccess_key=",journal);hex(journal,keys[2],16);
    fputc('\n',journal);
    if(phase(journal,"keys_saved_before_mutation")!=0)goto done;

    mutated=1;
    CHECK(mifare_desfire_change_key(tag,0,picc,factory),"PICC key change did not complete");
    CHECK(mifare_desfire_select_application(tag,NULL),"Cannot reselect PICC");
    CHECK(mifare_desfire_authenticate_aes(tag,0,picc),"Cannot verify new PICC AES key");
    CHECK(phase(journal,"picc_key_verified"),"Journal error");
    CHECK(mifare_desfire_change_key_settings(tag,KEY_SETTINGS),"PICC permissions change failed");
    CHECK(mifare_desfire_get_key_settings(tag,&settings,&max_keys),"Cannot verify PICC permissions");
    if(settings!=KEY_SETTINGS){fputs("Unexpected PICC permissions; stop.\n",stderr);goto done;}
    CHECK(mifare_desfire_create_application_aes(tag,aid,KEY_SETTINGS,2),"AES application creation failed");
    CHECK(phase(journal,"application_created"),"Journal error");
    CHECK(mifare_desfire_select_application(tag,aid),"Cannot select new application");
    CHECK(mifare_desfire_authenticate_aes(tag,0,zero_aes),"Cannot authenticate new application admin key");
    CHECK(mifare_desfire_change_key(tag,1,access,zero_aes),"Access key change failed");
    CHECK(phase(journal,"access_key_changed"),"Journal error");
    CHECK(mifare_desfire_change_key(tag,0,admin,zero_aes),"Application admin key change failed");
    CHECK(mifare_desfire_select_application(tag,aid),"Cannot reselect app");
    CHECK(mifare_desfire_authenticate_aes(tag,0,admin),"Cannot verify new application admin");
    CHECK(mifare_desfire_get_key_settings(tag,&settings,&max_keys),"Cannot verify application permissions");
    if(settings!=KEY_SETTINGS || (max_keys&0x0F)!=2){fputs("Unexpected application permissions; stop.\n",stderr);goto done;}
    CHECK(mifare_desfire_select_application(tag,aid),"Cannot reselect app for access verification");
    CHECK(mifare_desfire_authenticate_aes(tag,1,access),"Cannot verify separate access key");
    CHECK(phase(journal,"prepared_and_ev1_aes_verified"),"Journal error");
    puts("Prepared. Use ONLY access_key, aid_on_wire and keyNo from your private recovery file for ESP enrollment.");
    puts("EV2First verification on the ESP is still required. No door was opened.");
    rc=0;
done:
    if(rc && mutated) fputs("Card may be partially personalized. Retain recovery file; do not retry/format automatically.\n",stderr);
    if(journal && fclose(journal)!=0)rc=1;
    if(apps)mifare_desfire_free_application_ids(apps);
    if(connected)mifare_desfire_disconnect(tag);
    if(factory)mifare_desfire_key_free(factory);
    if(zero_aes)mifare_desfire_key_free(zero_aes);
    if(picc)mifare_desfire_key_free(picc);
    if(admin)mifare_desfire_key_free(admin);
    if(access)mifare_desfire_key_free(access);
    free(aid); free(uid);
    if(tags)freefare_free_tags(tags);
    if(dev)nfc_close(dev);
    if(ctx)nfc_exit(ctx);
    OPENSSL_cleanse(keys,sizeof(keys));
    return rc;
}
