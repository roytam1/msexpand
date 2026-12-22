/*
 * lz.c -- classic "SZDD" LZ expansion, faithful to the decompiled
 * Expand/ExpandOrCopyFile/GetHdr/LZDecode/ReadInBuf/WriteOutBuf code.
 * Also decodes the older COMPRESS.EXE formats: SZDD type B, the QBasic
 * SZDD variant and KWAJ methods 0-4.
 */
#include "expand.h"

#define LZ_SIG0 'S'
#define LZ_SIG1 'Z'
#define LZ_SIG2 'D'
#define LZ_SIG3 'D'
#define LZ_WINDOW_SIZE 4096
#define LZ_WINDOW_MASK (LZ_WINDOW_SIZE - 1)
#define LZ_WINDOW_FILL 0x20
#define LZ_START_A (LZ_WINDOW_SIZE - 16)
#define LZ_START_B (LZ_WINDOW_SIZE - 18)

/* The eight-byte comparison string used by IsCompressed in expand.exe is
   "SZDD" followed by the COMPRESS.EXE magic 88 F0 27 33. */
static const unsigned char g_LzMagic[8] = {
    'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33
};
static const unsigned char g_QbasicMagic[8] = {
    'S', 'Z', ' ', 0x88, 0xF0, 0x27, 0x33, 0xD1
};
static const unsigned char g_KwajMagic[8] = {
    'K', 'W', 'A', 'J', 0x88, 0xF0, 0x27, 0xD1
};

#define LZF_COPY   0
#define LZF_SZDD   1
#define LZF_QBASIC 2
#define LZF_KWAJ   3

typedef struct tagLZHEADER
{
    unsigned char b[20];
    int format;
    int method;
    unsigned long dataOff;
    unsigned long outSize;
    int haveSize;
    int windowStart;
    char missingChar;
} LZHEADER;

/* ------------------------------------------------------------------ */
static int ReadLittle32(const unsigned char *p)
{
    return (int)((unsigned long)p[0] |
                 ((unsigned long)p[1] << 8) |
                 ((unsigned long)p[2] << 16) |
                 ((unsigned long)p[3] << 24));
}

/* Reads the 14-byte header.  Returns 1 on success, negative on error. */
static int GetHdr(LZHEADER *hdr, HFILE fd, long *filesize)
{
    unsigned char raw[18];
    UINT n;

    memset(hdr, 0, sizeof(*hdr));
    *filesize = _llseek(fd, 0L, SEEK_END);
    if (*filesize < 0 || _llseek(fd, 0L, SEEK_SET) != 0L)
        return -1;
    n = _lread(fd, raw, 14);
    if (n != 14)
        return (n == (UINT)-1) ? -3 : -2;

    memcpy(hdr->b, raw, 14);
    memset(hdr->b + 14, 0, 6);
    *(long *)(hdr->b + 16) = *filesize;
    hdr->format = LZF_COPY;
    hdr->windowStart = LZ_START_A;

    if (memcmp(raw, g_LzMagic, 8) == 0)
    {
        hdr->format = LZF_SZDD;
        hdr->method = raw[8];
        hdr->missingChar = (char)raw[9];
        hdr->outSize = (unsigned long)ReadLittle32(raw + 10);
        hdr->haveSize = 1;
        hdr->dataOff = 14;
        hdr->windowStart = (raw[8] == 'B') ? LZ_START_B : LZ_START_A;
    }
    else if (memcmp(raw, g_QbasicMagic, 8) == 0)
    {
        hdr->format = LZF_QBASIC;
        hdr->method = 0;
        hdr->missingChar = 0;
        hdr->outSize = (unsigned long)ReadLittle32(raw + 8);
        hdr->haveSize = 1;
        hdr->dataOff = 12;
        hdr->windowStart = LZ_START_B;
    }
    else if (memcmp(raw, g_KwajMagic, 8) == 0)
    {
        unsigned int flags;
        hdr->format = LZF_KWAJ;
        hdr->method = (int)(raw[8] | ((unsigned int)raw[9] << 8));
        hdr->dataOff = (unsigned long)(raw[10] |
                                       ((unsigned int)raw[11] << 8));
        flags = (unsigned int)(raw[12] | ((unsigned int)raw[13] << 8));
        hdr->missingChar = 0;
        hdr->windowStart = LZ_START_B;
        if (flags & 0x0001)
        {
            UINT got = _lread(fd, raw + 14, 4);
            if (got != 4)
                return (got == (UINT)-1) ? -3 : -2;
            hdr->outSize = (unsigned long)ReadLittle32(raw + 14);
            hdr->haveSize = 1;
        }
    }
    return 1;
}

static int IsCompressed(const LZHEADER *hdr)
{
    return hdr->format != LZF_COPY;
}

/* ------------------------------------------------------------------ */
LZCTL *InitGlobalBuffers(void)
{
    LZCTL *c;
    int sizes[2];
    int i;

    c = (LZCTL *)LocalAlloc(LMEM_FIXED, sizeof(LZCTL));
    if (!c)
        return NULL;
    memset(c, 0, sizeof(LZCTL));

    sizes[0] = 32768;
    sizes[1] = 32768;
    c->in_size = sizes[0];
    c->out_size = sizes[1];
    c->dict = (unsigned char *)LocalAlloc(LMEM_FIXED, 4224);
    c->inbuf = (unsigned char *)LocalAlloc(LMEM_FIXED, (UINT)c->in_size + 1);
    c->outbuf = (unsigned char *)LocalAlloc(LMEM_FIXED, (UINT)c->out_size);
    while ((!c->inbuf || !c->outbuf) && c->in_size > 0)
    {
        c->in_size -= 1024;
        c->out_size -= 1024;
        if (c->inbuf) LocalFree(c->inbuf);
        if (c->outbuf) LocalFree(c->outbuf);
        c->inbuf = (unsigned char *)LocalAlloc(LMEM_FIXED,
                                                (UINT)c->in_size + 1);
        c->outbuf = (unsigned char *)LocalAlloc(LMEM_FIXED,
                                                 (UINT)c->out_size);
    }
    if (!c->dict || !c->inbuf || !c->outbuf)
    {
        FreeGlobalBuffers(c);
        return NULL;
    }
    for (i = 0; i < 4096 - 16; ++i)
        c->dict[i] = 0x20;
    return c;
}

void FreeGlobalBuffers(LZCTL *c)
{
    if (!c)
        return;
    if (c->dict)  LocalFree(c->dict);
    if (c->inbuf) LocalFree(c->inbuf);
    if (c->outbuf) LocalFree(c->outbuf);
    LocalFree(c);
}

/* ------------------------------------------------------------------ */
/* Growable output buffer used by the legacy decoders. */
typedef struct tagLZOUT
{
    unsigned char *p;
    unsigned long len;
    unsigned long cap;
    int grow;
} LZOUT;

static int LzOutInit(LZOUT *o, unsigned long cap, int grow)
{
    unsigned long c = cap ? cap : 1;
    o->p = (unsigned char *)calloc((size_t)c, 1);
    if (!o->p)
        return 0;
    o->len = 0;
    o->cap = c;
    o->grow = grow;
    return 1;
}

static int LzOutReserve(LZOUT *o, unsigned long extra)
{
    unsigned long need = o->len + extra;
    unsigned long cap;
    unsigned char *q;

    if (need < o->len)
        return 0;
    if (need <= o->cap)
        return 1;
    if (!o->grow)
        return 0;
    cap = o->cap;
    while (cap < need)
    {
        if (cap > 0x3FFFFFFFUL)
        {
            cap = need;
            break;
        }
        cap <<= 1;
    }
    q = (unsigned char *)realloc(o->p, (size_t)cap);
    if (!q)
        return 0;
    o->p = q;
    o->cap = cap;
    return 1;
}

/* ------------------------------------------------------------------ */
/* SZDD-style LZSS decoder shared by SZDD A/B, QBasic SZDD and KWAJ
 * method 2.  A control byte holds eight flags, least significant bit
 * first.  A set bit introduces a literal; a clear bit introduces a two
 * byte match (12-bit absolute window position and 4-bit length). */
static int LzDecodeLzss(const unsigned char *src, unsigned long srcLen,
                        int start, LZOUT *out, unsigned long want,
                        int haveWant)
{
    unsigned char dict[LZ_WINDOW_SIZE];
    int dictpos;
    int bitbuf;
    unsigned long spos;
    int i;
    int token;
    int b;
    int dist;
    int len;
    unsigned char ch;

    memset(dict, LZ_WINDOW_FILL, sizeof(dict));
    dictpos = start;
    bitbuf = 0;
    spos = 0;

    if (haveWant)
    {
        while (out->len < want)
        {
            unsigned long i2;
            bitbuf >>= 1;
            if ((bitbuf & 0x100) == 0)
            {
                if (spos >= srcLen)
                    return 1;
                bitbuf = (int)src[spos++] | 0xFF00;
            }
            if (spos >= srcLen)
                return 1;
            token = (int)src[spos++];

            if (bitbuf & 1)
            {
                /* Literal byte. */
                out->p[out->len++] = (unsigned char)token;
                dict[dictpos] = (unsigned char)token;
                dictpos = (dictpos + 1) & LZ_WINDOW_MASK;
            }
            else
            {
                /* Back-reference: 12-bit ring index + length 3..18. */
                if (spos >= srcLen)
                    return -3;
                b = (int)src[spos++];
                dist = ((b & 0xF0) << 4) | token;
                len = (b & 0x0F) + 3;
                for (i2 = 0; i2 < (unsigned long)len && out->len < want; ++i2)
                {
                    ch = dict[(dist + i2) & LZ_WINDOW_MASK];
                    out->p[out->len++] = ch;
                    dict[dictpos] = ch;
                    dictpos = (dictpos + 1) & LZ_WINDOW_MASK;
                }
            }
        }
        return 1;
    }

    /* No size field in the header: stop when the input stream ends. */
    while (spos < srcLen)
    {
        int flag = (int)src[spos++];
        int bit;
        for (bit = 0; bit < 8; ++bit)
        {
            if (flag & (1 << bit))
            {
                if (spos >= srcLen)
                    return 1;
                ch = src[spos++];
                if (!LzOutReserve(out, 1))
                    return 0;
                out->p[out->len++] = ch;
                dict[dictpos] = ch;
                dictpos = (dictpos + 1) & LZ_WINDOW_MASK;
            }
            else
            {
                int mpos, mlen;
                if (spos + 1 >= srcLen)
                    return 1;
                mpos = (int)src[spos++];
                mlen = (int)src[spos++];
                mpos |= (mlen & 0xF0) << 4;
                mlen = (mlen & 0x0F) + 3;
                if (!LzOutReserve(out, (unsigned long)mlen))
                    return 0;
                for (i = 0; i < mlen; ++i)
                {
                    ch = dict[mpos];
                    out->p[out->len++] = ch;
                    dict[dictpos] = ch;
                    dictpos = (dictpos + 1) & LZ_WINDOW_MASK;
                    mpos = (mpos + 1) & LZ_WINDOW_MASK;
                }
            }
        }
    }
    return 1;
}

static int LzDecodeStored(const unsigned char *src, unsigned long srcLen,
                          int invert, LZOUT *out, unsigned long want,
                          int haveWant)
{
    unsigned long n = haveWant ? want : srcLen;
    unsigned long i;

    if (haveWant && want > srcLen)
        return 0;
    if (!LzOutReserve(out, n))
        return 0;
    if (invert)
    {
        for (i = 0; i < n; ++i)
            out->p[out->len + i] = (unsigned char)(src[i] ^ 0xFF);
    }
    else
    {
        if (n)
            memcpy(out->p + out->len, src, (size_t)n);
    }
    out->len += n;
    return 1;
}

/* ------------------------------------------------------------------ */
/* KWAJ method 3: LZ + Huffman codes. */
#define KW_TREE_COUNT      5
#define KW_TABLE_BITS      11
#define KW_TABLE_SIZE      (1u << KW_TABLE_BITS)
#define KW_TABLE_MASK      (KW_TABLE_SIZE - 1u)
#define KW_MATCHLEN        0
#define KW_MATCHLEN2       1
#define KW_LITLEN          2
#define KW_OFFSET          3
#define KW_LITERAL         4

static const int g_KwTreeSize[KW_TREE_COUNT] = { 16, 16, 32, 64, 256 };

typedef struct tagKWTREE
{
    int count[17];
    int firstcode[17];
    int firstindex[17];
    int symbol[256];
    int maxlen;
    unsigned short table[KW_TABLE_SIZE];
} KWTREE;

typedef struct tagKWBITS
{
    const unsigned char *src;
    unsigned long len;
    unsigned long pos;
    unsigned long acc;
    int nbits;
    int eof;
} KWBITS;

static void KwBitsInit(KWBITS *b, const unsigned char *src,
                       unsigned long len)
{
    b->src = src;
    b->len = len;
    b->pos = 0;
    b->acc = 0;
    b->nbits = 0;
    b->eof = 0;
}

static void KwBitsFill(KWBITS *b)
{
    while (b->nbits <= 24 && !b->eof)
    {
        if (b->pos >= b->len)
        {
            b->eof = 1;
            break;
        }
        b->acc = (b->acc << 8) | (unsigned long)b->src[b->pos++];
        b->nbits += 8;
    }
}

static int KwBitsGet(KWBITS *b, int n)
{
    if (n <= 0)
        return 0;
    if (b->nbits < n)
    {
        KwBitsFill(b);
        if (b->nbits < n)
            return -1;
    }
    b->nbits -= n;
    return (int)((b->acc >> b->nbits) & ((1UL << n) - 1UL));
}

static void KwHuffBuild(KWTREE *h, unsigned char *lengths, int n)
{
    int i, l, code, index;

    memset(h->count, 0, sizeof(h->count));
    memset(h->firstcode, 0, sizeof(h->firstcode));
    memset(h->firstindex, 0, sizeof(h->firstindex));
    h->maxlen = 0;
    for (i = 0; i < n; ++i)
    {
        if (lengths[i] > 16)
            lengths[i] = 16;
        ++h->count[lengths[i]];
        if (lengths[i] > h->maxlen)
            h->maxlen = lengths[i];
    }
    code = 0;
    for (l = 1; l <= 16; ++l)
    {
        h->firstcode[l] = code;
        code = (code + h->count[l]) << 1;
    }
    index = 0;
    for (l = 1; l <= 16; ++l)
    {
        h->firstindex[l] = index;
        for (i = 0; i < n; ++i)
            if ((int)lengths[i] == l)
                h->symbol[index++] = i;
    }

    memset(h->table, 0, sizeof(h->table));
    for (l = 1; l <= KW_TABLE_BITS; ++l)
    {
        int start = h->firstindex[l];
        int cnt = h->count[l];
        int c = h->firstcode[l];
        int j;
        unsigned int span = 1u << (KW_TABLE_BITS - l);
        for (j = 0; j < cnt; ++j, ++c)
        {
            unsigned int sym = (unsigned int)h->symbol[start + j];
            unsigned int idx;
            unsigned int k;
            if (c >= (1 << l))
                continue;
            idx = (unsigned int)c << (KW_TABLE_BITS - l);
            if (idx + span > KW_TABLE_SIZE)
                continue;
            for (k = 0; k < span; ++k)
                h->table[idx + k] =
                    (unsigned short)((l << 8) | sym);
        }
    }
}

static int KwHuffDecode(const KWTREE *h, KWBITS *b)
{
    int code, len, index;

    if (b->nbits < KW_TABLE_BITS && !b->eof)
        KwBitsFill(b);
    if (b->nbits >= KW_TABLE_BITS)
    {
        unsigned int idx = (b->acc >> (b->nbits - KW_TABLE_BITS)) &
                           KW_TABLE_MASK;
        unsigned int entry = h->table[idx];
        if (entry)
        {
            len = (int)(entry >> 8);
            b->nbits -= len;
            return (int)(entry & 0xFF);
        }
    }
    code = 0;
    len = 0;
    for (;;)
    {
        int bit = KwBitsGet(b, 1);
        if (bit < 0)
            return -1;
        code = (code << 1) | bit;
        ++len;
        if (len > 16 || len > h->maxlen)
            return -1;
        if (h->count[len])
        {
            index = code - h->firstcode[len];
            if (index >= 0 && index < h->count[len])
                return h->symbol[h->firstindex[len] + index];
        }
    }
}

static int KwReadLengths(KWBITS *b, int type, unsigned char *lengths, int n)
{
    int i, prev;

    if (type == 0)
    {
        int len;
        if (n == 16) len = 4;
        else if (n == 32) len = 5;
        else if (n == 64) len = 6;
        else if (n == 256) len = 8;
        else return 0;
        for (i = 0; i < n; ++i)
            lengths[i] = (unsigned char)len;
        return 1;
    }

    prev = KwBitsGet(b, 4);
    if (prev < 0)
        return 0;
    lengths[0] = (unsigned char)prev;

    if (type == 3)
    {
        for (i = 1; i < n; ++i)
        {
            prev = KwBitsGet(b, 4);
            if (prev < 0)
                return 0;
            lengths[i] = (unsigned char)prev;
        }
        return 1;
    }

    for (i = 1; i < n; ++i)
    {
        if (type == 1)
        {
            int bit = KwBitsGet(b, 1);
            if (bit < 0)
                return 0;
            if (bit != 0)
            {
                bit = KwBitsGet(b, 1);
                if (bit < 0)
                    return 0;
                if (bit == 0)
                    ++prev;
                else
                {
                    prev = KwBitsGet(b, 4);
                    if (prev < 0)
                        return 0;
                }
            }
        }
        else if (type == 2)
        {
            int sel = KwBitsGet(b, 2);
            if (sel < 0)
                return 0;
            if (sel == 3)
            {
                prev = KwBitsGet(b, 4);
                if (prev < 0)
                    return 0;
            }
            else
                prev = prev + (sel - 1);
        }
        else
            return 0;
        if (prev < 0 || prev > 15)
            return 0;
        lengths[i] = (unsigned char)prev;
    }
    return 1;
}

static int KwajHuffDecode(const unsigned char *src, unsigned long srcLen,
                          LZOUT *out, unsigned long want, int haveWant)
{
    unsigned char window[LZ_WINDOW_SIZE];
    unsigned char lengths[256];
    KWTREE tree[KW_TREE_COUNT];
    int types[KW_TREE_COUNT];
    KWBITS bits;
    int pos = LZ_WINDOW_SIZE - 17;
    int selected = KW_MATCHLEN;
    int t;

    memset(window, LZ_WINDOW_FILL, sizeof(window));
    KwBitsInit(&bits, src, srcLen);

    for (t = 0; t < 6; ++t)
    {
        int type = KwBitsGet(&bits, 4);
        if (type < 0)
            return 0;
        if (t < KW_TREE_COUNT)
        {
            if (type > 3)
                return 0;
            types[t] = type;
        }
    }
    for (t = 0; t < KW_TREE_COUNT; ++t)
    {
        if (!KwReadLengths(&bits, types[t], lengths, g_KwTreeSize[t]))
            return 0;
        KwHuffBuild(&tree[t], lengths, g_KwTreeSize[t]);
    }

    for (;;)
    {
        int code;
        if (haveWant && out->len >= want)
            break;
        code = KwHuffDecode(&tree[selected], &bits);
        if (code < 0)
            break;
        if (code > 0)
        {
            int x = KwHuffDecode(&tree[KW_OFFSET], &bits);
            int y;
            int len, dist;
            if (x < 0)
                return 0;
            y = KwBitsGet(&bits, 6);
            if (y < 0)
                return 0;
            len = code + 2;
            dist = (x << 6) | y;
            if (!LzOutReserve(out, (unsigned long)len))
                return 0;
            while (len-- > 0)
            {
                int ch = window[(unsigned int)(pos - dist) &
                                LZ_WINDOW_MASK];
                window[pos] = (unsigned char)ch;
                out->p[out->len++] = (unsigned char)ch;
                pos = (pos + 1) & LZ_WINDOW_MASK;
            }
            if (haveWant && out->len > want)
                return 0;
            selected = KW_MATCHLEN;
        }
        else
        {
            int x = KwHuffDecode(&tree[KW_LITLEN], &bits);
            int n;
            if (x < 0)
                return 0;
            n = x + 1;
            selected = (x != 31) ? KW_MATCHLEN2 : KW_MATCHLEN;
            if (!LzOutReserve(out, (unsigned long)n))
                return 0;
            while (n-- > 0)
            {
                int ch = KwHuffDecode(&tree[KW_LITERAL], &bits);
                if (ch < 0)
                    return 0;
                window[pos] = (unsigned char)ch;
                out->p[out->len++] = (unsigned char)ch;
                pos = (pos + 1) & LZ_WINDOW_MASK;
            }
        }
        if (haveWant && out->len == want)
            break;              /* ignore trailing padding bits */
    }
    if (haveWant && out->len != want)
        return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
static int DecodeHeaderData(LZHEADER *hdr, const unsigned char *inData,
                            unsigned long inSize, unsigned char **outData,
                            unsigned long *outSize)
{
    LZOUT out;
    unsigned long dataLen;
    int ok = 0;

    *outData = NULL;
    *outSize = 0;
    if (hdr->dataOff > inSize)
        return -3;
    dataLen = inSize - hdr->dataOff;

    memset(&out, 0, sizeof(out));
    if (hdr->format == LZF_KWAJ && hdr->method == 4)
    {
        unsigned char *buf = NULL;
        unsigned long len = 0;
        if (!CabInflateKwaJ(inData + hdr->dataOff, dataLen, hdr->outSize,
                            hdr->haveSize, &buf, &len))
            return -3;
        *outData = buf;
        *outSize = len;
        return 1;
    }

    if (hdr->haveSize)
    {
        if (!LzOutInit(&out, hdr->outSize, 0))
            return -1;
    }
    else
    {
        if (!LzOutInit(&out, 4096, 1))
            return -1;
    }

    if (hdr->format == LZF_SZDD)
    {
        if (hdr->method != 'A' && hdr->method != 'B')
            ok = -8;
        else
            ok = LzDecodeLzss(inData + hdr->dataOff, dataLen,
                              hdr->windowStart, &out, hdr->outSize,
                              hdr->haveSize);
    }
    else if (hdr->format == LZF_QBASIC)
    {
        ok = LzDecodeLzss(inData + hdr->dataOff, dataLen, LZ_START_B,
                          &out, hdr->outSize, hdr->haveSize);
    }
    else if (hdr->format == LZF_KWAJ)
    {
        switch (hdr->method)
        {
        case 0:
        case 1:
            ok = LzDecodeStored(inData + hdr->dataOff, dataLen,
                                hdr->method == 1, &out,
                                hdr->outSize, hdr->haveSize);
            break;
        case 2:
            ok = LzDecodeLzss(inData + hdr->dataOff, dataLen, LZ_START_B,
                              &out, hdr->outSize, hdr->haveSize);
            break;
        case 3:
            ok = KwajHuffDecode(inData + hdr->dataOff, dataLen, &out,
                                hdr->outSize, hdr->haveSize);
            break;
        default:
            ok = -8;
            break;
        }
    }

    if (ok == 1)
    {
        *outData = out.p;
        *outSize = out.len;
        return 1;
    }
    free(out.p);
    return ok ? ok : -3;
}

/* ------------------------------------------------------------------ */
static int ExpandOrCopyFile(HFILE hIn, HFILE hOut, LZCTL *c, LZHEADER *hdr)
{
    unsigned char *inData;
    unsigned char *outData;
    long inSize;
    unsigned long outSize;
    int result;
    UINT written;
    FILETIME ftCreation, ftAccess, ftWrite;
    int haveTime;

    inSize = c->filesize;
    inData = (unsigned char *)malloc((size_t)(inSize > 0 ? inSize : 1));
    if (!inData)
        return -1;
    _llseek(hIn, 0L, SEEK_SET);
    if (_lread(hIn, inData, (UINT)inSize) != (UINT)inSize)
    {
        free(inData);
        return -1;
    }

    haveTime = GetFileTime((HANDLE)hIn, &ftCreation, &ftAccess, &ftWrite);

    if (IsCompressed(hdr))
    {
        outData = NULL;
        outSize = 0;
        result = DecodeHeaderData(hdr, inData, (unsigned long)inSize,
                                  &outData, &outSize);
        if (result == 1)
        {
            c->out_count = (int)outSize;
            _llseek(hOut, 0L, SEEK_SET);
            written = _lwrite(hOut, (LPSTR)outData, (UINT)outSize);
            if (written == (UINT)-1)
                result = -4;
            else if ((unsigned long)written != outSize)
                result = -2;
        }
        free(outData);
    }
    else
    {
        outSize = (unsigned long)inSize;
        _llseek(hIn, 0L, SEEK_SET);
        _llseek(hOut, 0L, SEEK_SET);
        written = _lwrite(hOut, (LPSTR)inData, (UINT)inSize);
        c->out_count = (int)written;
        if (written == (UINT)-1)
            result = -4;
        else if ((unsigned long)written != outSize)
            result = -2;
        else
            result = 1;
    }
    free(inData);

    if (result == 1 && haveTime)
        SetFileTime((HANDLE)hOut, &ftCreation, &ftAccess, &ftWrite);
    return result;
}

/* ------------------------------------------------------------------ */
/* Extension completion for legacy files that do not store the replaced
   character (QBasic SZDD and KWAJ). */
static const char *g_LegacyExtTable[] = {
    "ex", "e",  "co", "m",  "sc", "r",  "dl", "l",  "oc", "x",  "dr", "v",
    "vx", "d",  "38", "6",  "sy", "s",  "cp", "l",  "li", "b",  "tt", "f",
    "ch", "m",  "hl", "p",  "cn", "t",  "da", "t",  "tx", "t",  "wr", "i",
    "wa", "v",  "mi", "d",  "rm", "i",  "bm", "p",  "rl", "e",  "cu", "r",
    "do", "c",  "ic", "o",  "re", "g",  "rt", "f",  "ht", "m",  NULL, NULL
};

static void CompleteLegacyName(char *dest)
{
    size_t n, len;
    char *base, *p, *ext;
    int i;

    n = strlen(dest);
    if (n < 2)
        return;
    if (dest[n - 1] == '_' || dest[n - 1] == '$')
        dest[--n] = 0;
    base = dest;
    for (p = dest; *p; ++p)
    {
        if (*p == '\\' || *p == '/')
            base = p + 1;
    }
    ext = strrchr(base, '.');
    if (ext && ext[1] && ext[2] && !ext[3])
    {
        char a = (char)tolower((unsigned char)ext[1]);
        char b = (char)tolower((unsigned char)ext[2]);
        for (i = 0; g_LegacyExtTable[i]; i += 2)
        {
            if ((char)tolower((unsigned char)g_LegacyExtTable[i][0]) == a &&
                (char)tolower((unsigned char)g_LegacyExtTable[i][1]) == b)
            {
                len = strlen(g_LegacyExtTable[i + 1]);
                if (n + len < MAX_PATH)
                    strcat(ext + 1, g_LegacyExtTable[i + 1]);
                break;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
int Expand(LZCTL *c)
{
    LZHEADER hdr;
    HFILE hIn = -1;
    HFILE hOut;
    long size;
    int result;
    char dest[MAX_PATH];
    int compressed;
    int action;

    if (!c)
        return -6;

    hIn = _lopen(g_pszInFileName, OF_READ);
    if (hIn == -1)
        return -1;
    size = _llseek(hIn, 0L, SEEK_END);
    _llseek(hIn, 0L, SEEK_SET);
    if (size < 0)
    {
        _lclose(hIn);
        return -1;
    }
    c->filesize = size;

    result = GetHdr(&hdr, hIn, &size);
    if (result != 1 && size >= 14)
    {
        _lclose(hIn);
        return -1;
    }

    if (!g_pszOutFileName)
    {
        _lclose(hIn);
        return -7;
    }

    strncpy(dest, g_pszOutFileName, sizeof(dest) - 1);
    dest[sizeof(dest) - 1] = 0;
    compressed = IsCompressed(&hdr);
    if (g_bDoRename)
    {
        if (hdr.format == LZF_QBASIC || hdr.format == LZF_KWAJ)
        {
            CompleteLegacyName(dest);
        }
        else
        {
            /* Restore the '_' placeholder at the end of the name with the
               expansion character stored in byte 9 of the SZDD header. */
            size_t n = strlen(dest);
            char expchar = (char)hdr.b[9];
            const char *p;
            if (n > 0 && dest[n - 1] == '_')
            {
                for (p = dest; *p; ++p)
                {
                    if (*p >= 'A' && *p <= 'Z')
                    {
                        if (expchar >= 'a' && expchar <= 'z')
                            expchar = (char)(expchar - 32);
                        break;
                    }
                    if (*p >= 'a' && *p <= 'z')
                    {
                        if (expchar >= 'A' && expchar <= 'Z')
                            expchar = (char)(expchar + 32);
                        break;
                    }
                }
                dest[n - 1] = expchar;
            }
        }
    }

    action = 2 - compressed;
    if (!ProcessNotification(g_pszInFileName, dest, action))
    {
        _lclose(hIn);
        return 0;
    }

    hOut = _lcreat(dest, 0);
    if (hOut == -1)
    {
        _lclose(hIn);
        return -2;
    }

    result = ExpandOrCopyFile(hIn, hOut, c, &hdr);
    _lclose(hIn);
    _lclose(hOut);
    return result;
}
