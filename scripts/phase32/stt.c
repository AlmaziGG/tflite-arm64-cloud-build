#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include "sherpa-onnx/c-api/c-api.h"
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec*1000.0 + t.tv_nsec/1000000.0;
}
int main(void) {
    SherpaOnnxOnlineRecognizerConfig cfg = {0};
    cfg.feat_config.sample_rate = 16000;
    cfg.feat_config.feature_dim = 80;
    cfg.model_config.transducer.encoder = "encoder.int8.onnx";
    cfg.model_config.transducer.decoder = "decoder.onnx";
    cfg.model_config.transducer.joiner = "joiner.int8.onnx";
    cfg.model_config.tokens = "tokens.txt";
    cfg.model_config.num_threads = 2;
    cfg.model_config.provider = "cpu";
    cfg.decoding_method = "greedy_search";
    cfg.max_active_paths = 4;
    double start = now();
    const SherpaOnnxOnlineRecognizer *r = SherpaOnnxCreateOnlineRecognizer(&cfg);
    if (!r) return 2;
    const SherpaOnnxOnlineStream *s = SherpaOnnxCreateOnlineStream(r);
    if (!s) return 3;
    printf("startup %.6f\n",now()-start);
    int16_t block[320];
    float samples[320];
    int clock = 0, chunk = 0;
    for (;;) {
        size_t n = fread(block,sizeof(*block),320,stdin);
        if (ferror(stdin)) return 4;
        double before = now();
        if (n) {
            for(size_t i=0;i<n;i++) samples[i]=block[i]/32768.0f;
            SherpaOnnxOnlineStreamAcceptWaveform(s,16000,samples,n);
            clock += n;
            chunk++;
        } else SherpaOnnxOnlineStreamInputFinished(s);
        while(SherpaOnnxIsOnlineStreamReady(r,s)) SherpaOnnxDecodeOnlineStream(r,s);
        printf("ms %.6f\n",now()-before);
        if (!n || chunk%5==0) {
            const SherpaOnnxOnlineRecognizerResult *v = SherpaOnnxGetOnlineStreamResult(r,s);
            if (!v || !v->text) return 5;
            printf("%s %d %s\n",n?"partial":"final",clock,v->text);
            SherpaOnnxDestroyOnlineRecognizerResult(v);
        }
        if(!n) break;
    }
    FILE *status=fopen("/proc/self/smaps_rollup","r");
    char line[256];
    long pss;
    if(status) {
        while(fgets(line,sizeof(line),status)) if(sscanf(line,"Pss: %ld",&pss)==1) printf("pss %ld\n",pss);
        fclose(status);
    }
    SherpaOnnxDestroyOnlineStream(s);
    SherpaOnnxDestroyOnlineRecognizer(r);
    return 0;
}
