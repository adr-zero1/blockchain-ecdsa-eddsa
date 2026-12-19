"""Tests de Fp, des courbes de Weierstrass et d'ECDSA (vecteurs RFC 6979 P-256 et secp256k1)."""

import hashlib

import pytest

from crypto import ecdsa
from crypto.field import inv_mod, sqrt_mod, tonelli_shanks
from crypto.weierstrass import P256, SECP256K1


# ---------------------------------------------------------------------------
# Corps fini
# ---------------------------------------------------------------------------

def test_inv_mod():
    p = SECP256K1.p
    for a in (1, 2, 12345, p - 1, 2**200 + 7):
        assert (a * inv_mod(a, p)) % p == 1
    with pytest.raises(ZeroDivisionError):
        inv_mod(0, p)


@pytest.mark.parametrize("p", [SECP256K1.p, P256.p, 2**255 - 19, 17, 41])
def test_sqrt_mod(p):
    for a in (4, 9, 16, 2, 3, 5, 7, 11):
        if pow(a, (p - 1) // 2, p) == 1:          # a est un carre
            r = sqrt_mod(a, p)
            assert (r * r) % p == a % p


def test_tonelli_shanks_p_1mod8():
    p = 41                                       # 41 ≡ 1 (mod 8) : cas general
    for a in range(1, p):
        if pow(a, (p - 1) // 2, p) == 1:
            r = tonelli_shanks(a, p)
            assert (r * r) % p == a


# ---------------------------------------------------------------------------
# Courbes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("curve", [SECP256K1, P256])
def test_curve_parameters(curve):
    assert curve.is_on_curve(curve.G)
    assert curve.mul(curve.n, curve.G) is None            # n*G = O
    assert curve.mul(curve.n - 1, curve.G) == curve.neg(curve.G)


def test_group_law_properties():
    c = SECP256K1
    P, Q, R = c.mul(3, c.G), c.mul(5, c.G), c.mul(7, c.G)
    assert c.add(P, Q) == c.add(Q, P)                          # commutativite
    assert c.add(c.add(P, Q), R) == c.add(P, c.add(Q, R))      # associativite
    assert c.add(P, None) == P                                 # neutre
    assert c.add(P, c.neg(P)) is None                          # oppose
    assert c.add(P, P) == c.double(P) == c.mul(6, c.G)
    assert c.add(P, Q) == c.mul(8, c.G)                        # 3G + 5G = 8G


def test_montgomery_ladder_matches_double_and_add():
    c = SECP256K1
    for k in (1, 2, 3, 0xDEADBEEF, c.n - 1, 2**255 + 12345):
        assert c.mul_ladder(k, c.G) == c.mul(k, c.G)


# ---------------------------------------------------------------------------
# RFC 6979, annexe A.2.5 - NIST P-256
# ---------------------------------------------------------------------------

P256_X = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
P256_UX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
P256_UY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299

RFC6979_P256 = [
    # (hash, message, k, r, s)
    (hashlib.sha1, b"sample",
     0x882905F1227FD620FBF2ABF21244F0BA83D0DC3A9103DBBEE43A1FB858109DB4,
     0x61340C88C3AAEBEB4F6D667F672CA9759A6CCAA9FA8811313039EE4A35471D32,
     0x6D7F147DAC089441BB2E2FE8F7A3FA264B9C475098FDCF6E00D7C996E1B8B7EB),
    (hashlib.sha224, b"sample",
     0x103F90EE9DC52E5E7FB5132B7033C63066D194321491862059967C715985D473,
     0x53B2FFF5D1752B2C689DF257C04C40A587FABABB3F6FC2702F1343AF7CA9AA3F,
     0xB9AFB64FDC03DC1A131C7D2386D11E349F070AA432A4ACC918BEA988BF75C74C),
    (hashlib.sha256, b"sample",
     0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
     0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
     0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
    (hashlib.sha384, b"sample",
     0x09F634B188CEFD98E7EC88B1AA9852D734D0BC272F7D2A47DECC6EBEB375AAD4,
     0x0EAFEA039B20E9B42309FB1D89E213057CBF973DC0CFC8F129EDDDC800EF7719,
     0x4861F0491E6998B9455193E34E7B0D284DDD7149A74B95B9261F13ABDE940954),
    (hashlib.sha512, b"sample",
     0x5FA81C63109BADB88C1F367B47DA606DA28CAD69AA22C4FE6AD7DF73A7173AA5,
     0x8496A60B5E9B47C825488827E0495B0E3FA109EC4568FD3F8D1097678EB97F00,
     0x2362AB1ADBE2B8ADF9CB9EDAB740EA6049C028114F2460F96554F61FAE3302FE),
    (hashlib.sha1, b"test",
     0x8C9520267C55D6B980DF741E56B4ADEE114D84FBFA2E62137954164028632A2E,
     0x0CBCC86FD6ABD1D99E703E1EC50069EE5C0B4BA4B9AC60E409E8EC5910D81A89,
     0x01B9D7B73DFAA60D5651EC4591A0136F87653E0FD780C3B1BC872FFDEAE479B1),
    (hashlib.sha224, b"test",
     0x669F4426F2688B8BE0DB3A6BD1989BDAEFFF84B649EEB84F3DD26080F667FAA7,
     0xC37EDB6F0AE79D47C3C27E962FA269BB4F441770357E114EE511F662EC34A692,
     0xC820053A05791E521FCAAD6042D40AEA1D6B1A540138558F47D0719800E18F2D),
    (hashlib.sha256, b"test",
     0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
     0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
     0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083),
    (hashlib.sha384, b"test",
     0x16AEFFA357260B04B1DD199693960740066C1A8F3E8EDD79070AA914D361B3B8,
     0x83910E8B48BB0C74244EBDF7F07A1C5413D61472BD941EF3920E623FBCCEBEB6,
     0x8DDBEC54CF8CD5874883841D712142A56A8D0F218F5003CB0296B6B509619F2C),
    (hashlib.sha512, b"test",
     0x6915D11632ACA3C40D5D51C08DAF9C555933819548784480E93499000D9F0B7F,
     0x461D93F31B6540894788FD206C07CFA0CC35F46FA3C91816FFF1040AD1581A04,
     0x39AF9F15DE0DB8D97E72719C74820D304CE5226E32DEDAE67519E840D1194E55),
]


def test_rfc6979_p256_public_key():
    assert ecdsa.public_key(P256_X, P256) == (P256_UX, P256_UY)


@pytest.mark.parametrize("hashfunc,msg,k,r,s", RFC6979_P256,
                         ids=[f"{v[0]().name}-{v[1].decode()}" for v in RFC6979_P256])
def test_rfc6979_p256_vectors(hashfunc, msg, k, r, s):
    # 1) le nonce deterministe est exactement celui de la RFC
    h1 = hashfunc(msg).digest()
    assert next(ecdsa.rfc6979_nonces(P256_X, h1, P256, hashfunc)) == k
    # 2) la signature (sans normalisation low-s, comme dans la RFC) est identique
    assert ecdsa.sign(P256_X, msg, P256, hashfunc, low_s=False) == (r, s)
    # 3) elle se verifie avec la cle publique de la RFC
    assert ecdsa.verify((P256_UX, P256_UY), msg, (r, s), P256, hashfunc)


# ---------------------------------------------------------------------------
# secp256k1 / SHA-256
# ---------------------------------------------------------------------------

N = SECP256K1.n
SECP256K1_VECTORS = [
    # (d, message, k, r, s_brut)  - s_brut = avant normalisation low-s
    (1, b"Satoshi Nakamoto",
     0x8F8A276C19F4149656B280621E358CCE24F5F52542772691EE69063B74F15D15,
     0x934B1EA10A4B3C1757E2B0C017D0B6143CE3C9A7E6A4A49860D7A6AB210EE3D8,
     0xDBBD3162D46E9F9BEF7FEB87C16DC13B4F6568A87F4E83F728E2443BA586675C),
    (1, b"All those moments will be lost in time, like tears in rain. Time to die...",
     0x38AA22D72376B4DBC472E06C3BA403EE0A394DA63FC58D88686C611ABA98D6B3,
     0x8600DBD41E348FE5C9465AB92D23E3DB8B98B873BEECD930736488696438CB6B,
     0xAB8019BBD8B6924CC4099FE625340FFB1EAAC34BF4477DAA39D0835429094520),
    (N - 1, b"Satoshi Nakamoto",
     0x33A19B60E25FB6F4435AF53A3D42D493644827367E6453928554F43E49AA6F90,
     0xFD567D121DB66E382991534ADA77A6BD3106F0A1098C231E47993447CD6AF2D0,
     0x94C632F14E4379FC1EA610A3DF5A375152549736425EE17CEBE10ABBC2A2826C),
    (0xF8B8AF8CE3C7CCA5E300D33939540C10D45CE001B8F252BFBC57BA0342904181, b"Alan Turing",
     0x525A82B70E67874398067543FD84C83D30C175FDC45FDEEE082FE13B1D7CFDF1,
     0x7063AE83E7F62BBB171798131B4A0564B956930092B33B07B395615D9EC7E15C,
     0xA72033E1FF5CA1EA8D0C99001CB45F0272D3BE7525D3049C0D9E98DC7582B857),
    (0xE91671C46231F833A6406CCBEA0E3E392C76C167BAC1CB013F6F1013980455C2,
     b"There is a computer disease that anybody who works with computers knows about. "
     b"It's a very serious disease and it interferes completely with the work. "
     b"The trouble with computers is that you 'play' with them!",
     0x1F4B84C23A86A221D233F2521BE018D9318639D5B8BBD6374A8A59232D16AD3D,
     0xB552EDD27580141F3B2A5463048CB7CD3E047B97C9F98076C32DBDF85A68718B,
     0x279FA72DD19BFAE05577E06C7C0C1900C371FCD5893F7E1D56A37D30174671F6),
]


@pytest.mark.parametrize("d,msg,k,r,s_raw", SECP256K1_VECTORS,
                         ids=[v[1][:16].decode() for v in SECP256K1_VECTORS])
def test_secp256k1_vectors(d, msg, k, r, s_raw):
    Q = ecdsa.public_key(d)
    h1 = hashlib.sha256(msg).digest()
    assert next(ecdsa.rfc6979_nonces(d, h1, SECP256K1)) == k
    # sans low-s : signature brute
    assert ecdsa.sign(d, msg, low_s=False) == (r, s_raw)
    # avec low-s (defaut, comme Bitcoin) : s = min(s, n - s)
    sig = ecdsa.sign(d, msg)
    assert sig == (r, min(s_raw, N - s_raw))
    assert ecdsa.is_low_s(sig[1])
    assert ecdsa.verify(Q, msg, sig, require_low_s=True)


def test_sign_verify_random_keys():
    for _ in range(3):
        d, Q = ecdsa.generate_keypair()
        msg = b"transaction de test"
        sig = ecdsa.sign(d, msg)
        assert ecdsa.verify(Q, msg, sig)
        assert not ecdsa.verify(Q, b"transaction modifiee", sig)        # message modifie
        assert not ecdsa.verify(Q, msg, (sig[0], (sig[1] + 1) % N))     # signature modifiee
        _, Q2 = ecdsa.generate_keypair()
        assert not ecdsa.verify(Q2, msg, sig)                           # mauvaise cle


def test_signature_is_deterministic():
    d = 0x1234567890ABCDEF
    assert ecdsa.sign(d, b"m") == ecdsa.sign(d, b"m")
    assert ecdsa.sign(d, b"m") != ecdsa.sign(d, b"m2")


def test_malleability_and_low_s():
    d, Q = ecdsa.generate_keypair()
    msg = b"payer 10 a Bob"
    r, s = ecdsa.sign(d, msg)
    mauled = (r, N - s)
    # (r, n - s) est mathematiquement valide...
    assert ecdsa.verify(Q, msg, mauled)
    # ...mais refusee des qu'on impose la forme canonique low-s
    assert not ecdsa.verify(Q, msg, mauled, require_low_s=True)
    assert ecdsa.normalize_s(mauled) == (r, s)


def test_verify_rejects_out_of_range():
    d, Q = ecdsa.generate_keypair()
    assert not ecdsa.verify(Q, b"m", (0, 1))
    assert not ecdsa.verify(Q, b"m", (1, N))
    assert not ecdsa.verify(None, b"m", (1, 1))
    assert not ecdsa.verify((1, 1), b"m", ecdsa.sign(d, b"m"))    # point hors courbe


def test_encodings_roundtrip():
    d, Q = ecdsa.generate_keypair()
    enc = ecdsa.encode_public_key(Q)
    assert len(enc) == 33 and enc[0] in (2, 3)
    assert ecdsa.decode_public_key(enc) == Q
    sig = ecdsa.sign(d, b"m")
    raw = ecdsa.encode_signature(sig)
    assert len(raw) == 64
    assert ecdsa.decode_signature(raw) == sig
