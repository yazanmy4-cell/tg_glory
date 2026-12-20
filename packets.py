import struct, time, random
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

BR_MODE_ID = 1
BR_MAP_ID  = 1

TEAM_MODE = True
TEAM_SIZE = 4
TEAM_BOTS = 4

NEW_DELAY         = 0.05
START_INTERVAL    = 0.15
MAX_MATCH_DURATION= 1500
MATCH_IDLE_TIMEOUT= 30.0

TEAM_PEER_WAIT     = 10.0
TEAM_CREATE_WAIT   = 0.2
TEAM_INVITE_WAIT   = 0.2
TEAM_INVITE_MAX    = 30.0
TEAM_HEARTBEAT     = 0.8
TEAM_IDLE_ITERS    = 120
TEAM_START_DELAY   = 0.15
TEAM_FINAL_WAIT    = 0.1
TEAM_READY_DELAY   = 0.1

CYCLE_ACTIVE_SECONDS = 540
CYCLE_RECONNECT_WAIT = 2.0

AES_KEY = b"4>!?DMF*4U+:T$.4"
AES_IV  = b"tru1*eN!tIC.b}j~"

HEX_KEY = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"

REGION_LANG = {
    "ME":"ar","IND":"hi","ID":"id","VN":"vi","TH":"th","BD":"bn",
    "PK":"ur","TW":"zh","RU":"ru","CIS":"ru","SAC":"es","BR":"pt",
    "NA":"es","SG":"en","US":"es","EU":"de","LK":"en",
}

def _varint(n):
    if n < 0: return b""
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n: out.append(b | 0x80)
        else:
            out.append(b); break
    return bytes(out)

def create_proto(fields):
    buf = bytearray()
    for fn, v in fields.items():
        fn = int(fn)
        if isinstance(v, int):
            buf += _varint((fn << 3) | 0)
            buf += _varint(v)
        elif isinstance(v, str):
            enc = v.encode("utf-8")
            buf += _varint((fn << 3) | 2)
            buf += _varint(len(enc))
            buf += enc
        elif isinstance(v, (bytes, bytearray)):
            buf += _varint((fn << 3) | 2)
            buf += _varint(len(v))
            buf += v
        elif isinstance(v, dict):
            sub = create_proto(v)
            buf += _varint((fn << 3) | 2)
            buf += _varint(len(sub))
            buf += sub
        elif isinstance(v, list):
            for item in v:
                if isinstance(item, dict):
                    sub = create_proto(item)
                    buf += _varint((fn << 3) | 2)
                    buf += _varint(len(sub))
                    buf += sub
    return bytes(buf)

def aes_cbc(data, key=AES_KEY, iv=AES_IV):
    c = AES.new(key, AES.MODE_CBC, iv)
    return c.encrypt(pad(data, AES.block_size))

def encrypt_hex(hex_data):
    return aes_cbc(bytes.fromhex(hex_data)).hex()

def make_packet(proto_hex, prefix, key=AES_KEY, iv=AES_IV):
    A = encrypt_hex(proto_hex)
    O = len(A) // 2
    H = hex(O)[2:]
    H = H if len(H) > 1 else "0" + H
    return bytes.fromhex(prefix + "0" * (8 - len(H)) + H + A)

_BRR_14_1 = "08FBA33B0522052002041B0222220007000C00010004000547E265AE1080779546762514110104076fa2e8770e748c3f6a68ed75000000ff08080500cacfa16d"
_BRR_14_3 = "0107090a0b120f19202729"
_BRR_14_7 = "1002"
_BRR_14_11 = "0362625351"

def _br_prefix(region="BD"):
    r = str(region or "BD").upper()
    if r == "IND": return "0514"
    if r == "BD":  return "0519"
    return "0515"

def create_team(key=AES_KEY, iv=AES_IV, game_version="1.135.3", region="BD"):
    reg = str(region or "BD").upper()
    fields = {
        1: 1,
        2: {
            2: bytes.fromhex("01"), 3: 1, 4: 3, 5: "en",
            8: [{1:"IDC2",3:reg},{1:"IDC3",3:reg},{1:"IDC1",3:reg}],
            9: 2,
            10: bytes.fromhex("01090a0b1219202729"),
            11: 1, 13: 1,
            14: {
                1: _BRR_14_1, 2: 181, 3: bytes.fromhex(_BRR_14_3),
                4: "vYY]", 6: 12, 7: bytes.fromhex(_BRR_14_7),
                8: str(game_version), 9: 6, 10: 1,
                11: b"\x03" + _BRR_14_11.encode(),
            },
            19: 329, 21: bytes.fromhex("374f521955"),
            24: [{1:3,2:395},{1:4,2:392},{1:5,2:192},
                 {1:29,2:204},{1:22,2:120},{1:14,2:175},{1:21}],
        }
    }
    return make_packet(create_proto(fields).hex(), _br_prefix(reg), key, iv)

def join_match(account_id, group_id, key=AES_KEY, iv=AES_IV, region="BD", game_version="1.135.3"):
    reg = str(region or "BD").upper()
    fields = {
        1: 4,
        2: {
            1: int(account_id), 3: int(account_id),
            4: bytes.fromhex("0107090a0b120f19202729"), 8: 1,
            9: {
                1: _BRR_14_1, 2: 235, 3: {14:80, 11:86},
                4: "{Y\\R", 6: 13, 7: {2:4},
                8: str(game_version), 9: 2, 10: 1,
                11: "0362625351",
            },
            10: str(group_id), 11: {1:"IDC1",2:107,3:reg},
            13: "en", 16: "374f5219", 20: {1:21},
            23: "a_6534489873065906362",
            24: "https://dl-sg-production.freefiremobile.com/",
            27: {1:2, 2:4},
        }
    }
    return make_packet(create_proto(fields).hex(), _br_prefix(reg), key, iv)

def start_match(account_id, key=AES_KEY, iv=AES_IV, region="BD"):
    reg = str(region or "BD").upper()
    fields = {1: 9, 2: {1: int(account_id), 7: {1:"IDC1", 2:410, 3:reg}}}
    return make_packet(create_proto(fields).hex(), _br_prefix(reg), key, iv)

def get_team(account_id, key=AES_KEY, iv=AES_IV):
    return make_packet(create_proto({1:72, 2:{1:int(account_id)}}).hex(), "0515", key, iv)

def invite_player(target_uid, key=AES_KEY, iv=AES_IV, region="BD"):
    reg = str(region or "BD").upper()
    fields = {1: 2, 2: {1: int(target_uid), 3: {1:"IDC1", 2:500, 3:reg}}}
    return make_packet(create_proto(fields).hex(), _br_prefix(reg), key, iv)

def accept_invite(target_uid, group_id, key=AES_KEY, iv=AES_IV, region="BD"):
    reg = str(region or "BD").upper()
    fields = {1: 3, 2: {1: int(target_uid), 2: str(group_id), 3: {1:"IDC1", 2:500, 3:reg}}}
    return make_packet(create_proto(fields).hex(), _br_prefix(reg), key, iv)

def ready_for_game(uid, key=AES_KEY, iv=AES_IV, region="BD"):
    reg = str(region or "BD").upper()
    fields = {1: 5, 2: {1: int(uid), 2: 1, 3: {1:"IDC1", 2:500, 3:reg}}}
    return make_packet(create_proto(fields).hex(), _br_prefix(reg), key, iv)

def team_fresh(account_id, key=AES_KEY, iv=AES_IV):
    return make_packet(create_proto({1:17, 2:{1:int(account_id)}}).hex(), "0515", key, iv)

def start_match_team(account_id, key=AES_KEY, iv=AES_IV, region="BD"):
    return start_match(account_id, key, iv, region)

BR_HEX = (
    "12ff093a111a064555524f50450a044944433110aa013a101a064555524f50450a044944433210316290094207312e3133352e32"
    "0a80013038384638324246303241393637363730323031303130303030303030303030303030313630303031303031353030303232"
    "3246393745454530463030303030303436373632353134303030303030303030303030303030303030303030303030303030303030"
    "3030303030303066663030303030303030636163666131366410241afb02735d5e571400024a775d45414d1a041b1c001f110104"
    "49715f4243481a001e1d071c1703004b1a4066785c524570735c51486775421b5c5a4c07504042685a63610816054e19025e7519"
    "6001477c015165406370195f5547404e4550640103020f1304064863754268676c755f65576e40467e5f0a417a4701026d675d6e"
    "73670b1108495a4c6a0b78470b740065645e525a057258425f584a447d4e6759440c11044e7c596d7f4b625f7d04055a47505c4e"
    "1d6b5b4107447d7201057d7f0f14084e430457674f7e517d72015172415d027473577c4d615f79535256780911030f4d5e027a79"
    "7f614165067806505d53777750475e75064257076500460817014e741e7e5078487e7a7c465e7669767153497064605a737667"
    "7773550d160148037e18675966787f4c42607a645f577e7b441b460776026b18685d0b110205490060020f7067617565467470"
    "6671797f41067346677c4e06585e780f15074c57047b40517075415f6364027259674b5b0166407f7340600407770a22047a5d"
    "5c52300b3a0a16730506716272751613480350015ae90403626253513635686e556f4e36416456324b796f566c636f47777648"
    "4f624e56526c4d727073504b4f43654177616848494176795556497273743752737149734a7a786b3247525268377a2f637664"
    "626d504f6a73552f79626d38547a4c69586d2f474351696d494b53486833447955726f39515152756c34545350626d6d624b79"
    "49565937545671577059455372323646572f59624578507338514f706d317372785455736c30796a434144444d4f34616a654b"
    "615753366361496c554b4963797a494e396d52516f715277687939797257476d337a644345337a6a61436f492f5a585233656f"
    "65365a42647a64677654636b6b665733356e4d4c6a6a565072564b6433523172756174394e50514150724a5546627859696c4c"
    "5a3859707336654d5447666b6649793574666a526c314d4648706b51774c6373374439656378566c41636f374e664f6d2b3065"
    "4756466c4434744478706771385533595973587645384842502f70666c767a737138316a32524f4d7857437556445442492f68"
    "4735625462773166456e4249725162762b636144775147696f74554e316d4c4b77734379456f4766706746614251457645672b"
    "736a764c4c78704743334c304a5344532f74526169504354553344374e6249306547516651622f5a466f4c36455630775a324d"
    "6f583932414c572f5049752f56634663584e70596b356f7966326151416a536971486a2f363276354843644f52555130357875"
    "4e6171795251625653704654303137655237675255636b4966366c6f447476342b514e4a4670766d74757077707774396a5a59"
    "74437a4b56743657726d6e36785837706658456251555434684f37580a0101100140014a0801090a0b121920275801"
    "a201050803108b03a201050804108803a20105080510c001a20105081d10cc01a2010408161078a20105080e10af01a2010208150801"
)

def br_start_packet_bytes():
    return bytes.fromhex(BR_HEX)