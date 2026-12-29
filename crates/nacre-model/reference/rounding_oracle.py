"""Generate independent binary32 rounding fixtures using Decimal arithmetic.

Run from the repository root with the reference virtualenv Python. Output
words are little-endian hexadecimal. Decimal precision is checked twice;
no computed result is rounded through binary64 before choosing binary32.
"""

from decimal import Decimal, localcontext
from pathlib import Path
from struct import pack, unpack


INFINITY = 0x7F800000


def value(bits):
    if bits == INFINITY:
        # The next binade begins at 2**128, so this is the overflow boundary
        # neighbor used to round the last finite value.
        return Decimal(2) ** 128
    return Decimal.from_float(unpack('<f', pack('<I', bits))[0])


def bits_near(x):
    bits = unpack('<I', pack('<f', float(x)))[0]
    return {b for b in (bits - 1, bits, bits + 1) if 0 <= b < 2**32}


def rounded(y):
    lo, hi = 0, INFINITY
    while lo < hi:
        mid = (lo + hi) // 2
        boundary = (value(mid) + value(mid + 1)) / 2
        if y > boundary or (y == boundary and mid & 1):
            lo = mid + 1
        else:
            hi = mid
    return lo


def oracle(operation, input_bits, precision):
    with localcontext() as ctx:
        ctx.prec = precision
        x = value(input_bits)
        if abs(x) >= 128:
            # e**128 > 2**150. This also covers finite maximum magnitude.
            return 0 if x < 0 else INFINITY if operation == 'exp' else 0x3F800000
        e = x.exp()
        y = e if operation == 'exp' else e / (1 + e)
        return rounded(y)


def le(bits):
    return pack('<I', bits).hex()


def write_fixture():
    # The first sixteen sigmoid inputs use odd j in 1..15. The two scales
    # account for the different spacing immediately above and below 0.5.
    r2 = [(j * 2.0**-23, -j * 2.0**-24) for j in range(1, 16, 2)]
    r2 = [unpack('<I', pack('<f', x))[0] for pair in r2 for x in pair]
    tails = {0, 0x80000000, 1, 0x80000001, 0x007FFFFF, 0x807FFFFF,
             0x00800000, 0x80800000, 0x7F7FFFFF, 0xFF7FFFFF}
    exp_inputs = set(tails)
    sigmoid_inputs = set(tails)
    with localcontext() as ctx:
        ctx.prec = 180
        # Adjacent input words around the output binade boundaries and the
        # lower rounding midpoint of each binade, including the transitions
        # to zero, normal values and infinity.
        for k in range(-149, 129):
            v = Decimal(2) ** k
            spacing = Decimal(2) ** max(-149, k - 24)
            exp_inputs |= bits_near(v.ln())
            exp_inputs |= bits_near((v - spacing / 2).ln())
        exp_inputs |= bits_near((1 + Decimal(2)**-24).ln())
        for k in (-25, -24, -23):
            exp_inputs |= bits_near(Decimal(2)**k)
            exp_inputs |= bits_near(-Decimal(2)**k)
        for y in (Decimal(2)**-150, Decimal(2)**-149,
                  Decimal(2)**-126 - Decimal(2)**-150,
                  Decimal('0.5') - Decimal(2)**-26,
                  Decimal('0.5') + Decimal(2)**-25,
                  1 - Decimal(2)**-25):
            sigmoid_inputs |= bits_near((y / (1 - y)).ln())
        for j in range(-16, 17):
            exp_inputs |= bits_near(Decimal(j) / 8)
            sigmoid_inputs |= bits_near(Decimal(j) / 8)
    # The predecessor bit pattern of 0x80000000 is NaN, and the same is
    # true of the predecessor of +0 in an unsigned word. Exclude these.
    def finite(bits):
        return bits & 0x7F800000 != 0x7F800000
    records = [('sigmoid', b) for b in r2]
    records += [('sigmoid', b) for b in sorted(sigmoid_inputs - set(r2)) if finite(b)]
    records += [('exp', b) for b in sorted(exp_inputs) if finite(b)]
    path = Path(__file__).parent / 'rounding_vectors.tsv'
    with path.open('w', encoding='utf-8', newline='\n') as out:
        out.write('# operation\tinput binary32 LE\tnearest binary32 LE (first 16 test spacing near 0.5)\n')
        for op, b in records:
            result = oracle(op, b, 180)
            assert result == oracle(op, b, 125), (op, le(b))
            out.write(f'{op}\t{le(b)}\t{le(result)}\n')
    print(f'{len(records)} independently rounded values in {path}')


if __name__ == '__main__':
    write_fixture()
