namespace DNSConformance.Core.RawDns
{

    /// <summary>
    /// The DSO-TYPEs this suite speaks: RFC 8490 §7 and RFC 8765 §6.
    /// </summary>
    public static class RawDsoType
    {
        public const UInt16 Keepalive          = 0x0001;
        public const UInt16 RetryDelay         = 0x0002;
        public const UInt16 EncryptionPadding  = 0x0003;
        public const UInt16 Subscribe          = 0x0040;
        public const UInt16 Push               = 0x0041;
        public const UInt16 Unsubscribe        = 0x0042;
        public const UInt16 Reconfirm          = 0x0043;

        /// <summary>
        /// A DSO-TYPE nobody implements: RFC 8490 §10.3 reserves 0xF800 to 0xFBFF
        /// for experimental and local use, so no standard can give it a meaning.
        /// </summary>
        public const UInt16 Experimental       = 0xF9A5;
    }


    /// <summary>
    /// One TLV of a DSO message (RFC 8490 §5.4.4): DSO-TYPE, DSO-LENGTH, DSO-DATA.
    /// </summary>
    public sealed record RawDsoTlv(UInt16 Type, Byte[] Data)
    {

        public Int32 WireLength
            => 4 + Data.Length;

        /// <summary>
        /// The Keepalive TLV (RFC 8490 §7.1): the inactivity timeout and the
        /// keepalive interval, in milliseconds, each 32 bits in network order.
        /// </summary>
        public static RawDsoTlv Keepalive(UInt32 InactivityTimeoutMs,
                                          UInt32 KeepaliveIntervalMs)

            => new (RawDsoType.Keepalive, [.. BigEndian(InactivityTimeoutMs), .. BigEndian(KeepaliveIntervalMs)]);

        /// <summary>
        /// The Retry Delay TLV (RFC 8490 §7.2): milliseconds, 32 bits.
        /// </summary>
        public static RawDsoTlv RetryDelay(UInt32 DelayMs)
            => new (RawDsoType.RetryDelay, BigEndian(DelayMs));

        /// <summary>
        /// The Encryption Padding TLV (RFC 8490 §7.3), of the given number of octets.
        /// </summary>
        public static RawDsoTlv Padding(Int32 Octets, Byte Fill = 0x00)
            => new (RawDsoType.EncryptionPadding, Enumerable.Repeat(Fill, Octets).ToArray());

        /// <summary>
        /// The SUBSCRIBE TLV (RFC 8765 §6.2.1): NAME, TYPE and CLASS, the name
        /// uncompressed.
        /// </summary>
        public static RawDsoTlv Subscribe(String Name, UInt16 Type, UInt16 Class = RawDnsClass.IN)
            => new (RawDsoType.Subscribe, [.. RawDnsWriter.NameBytes(Name), .. BigEndian16(Type), .. BigEndian16(Class)]);

        /// <summary>
        /// The UNSUBSCRIBE TLV (RFC 8765 §6.4.1): the MESSAGE ID of the SUBSCRIBE.
        /// </summary>
        public static RawDsoTlv Unsubscribe(UInt16 SubscribeMessageId)
            => new (RawDsoType.Unsubscribe, BigEndian16(SubscribeMessageId));

        /// <summary>
        /// The RECONFIRM TLV (RFC 8765 §6.5.1): NAME, TYPE, CLASS and RDATA.
        /// </summary>
        public static RawDsoTlv Reconfirm(String Name, UInt16 Type, UInt16 Class, Byte[] RData)
            => new (RawDsoType.Reconfirm, [.. RawDnsWriter.NameBytes(Name), .. BigEndian16(Type), .. BigEndian16(Class), .. RData]);

        public UInt32 U32At(Int32 Offset)
            => (UInt32) (Data[Offset] << 24 | Data[Offset + 1] << 16 | Data[Offset + 2] << 8 | Data[Offset + 3]);

        private static Byte[] BigEndian16(UInt16 Value)
            => [(Byte) (Value >> 8), (Byte) Value];

        private static Byte[] BigEndian(UInt32 Value)
            => [(Byte) (Value >> 24), (Byte) (Value >> 16), (Byte) (Value >> 8), (Byte) Value];

        public override String ToString()
            => $"TLV 0x{Type:X4} ({Data.Length} octets)";

    }


    /// <summary>
    /// One change notification of a PUSH (RFC 8765 §6.3.1). A TTL below 2^31
    /// adds the record, 0xFFFFFFFF removes it, 0xFFFFFFFE removes a collection.
    /// </summary>
    public sealed record RawPushChange(RawName Name, UInt16 Type, UInt16 Class, UInt32 Ttl, Byte[] RData)
    {

        public const UInt32 RemoveOne         = 0xFFFFFFFF;
        public const UInt32 RemoveCollective  = 0xFFFFFFFE;

        public Boolean IsAdd
            => Ttl <= 0x7FFFFFFF;

        public override String ToString()
            => $"{Name.Presentation} {Type} {Class} TTL 0x{Ttl:X8} RDATA {Convert.ToHexString(RData)}";

    }


    /// <summary>
    /// A DSO message read from the wire (RFC 8490 §5.4), by the suite and not by
    /// Hermod: the twelve octets of the DNS header with OPCODE 6, then TLVs where
    /// the sections would be.
    /// </summary>
    public sealed class RawDsoMessage
    {

        public const Byte DSOOpcode = 6;

        public required UInt16                   MessageId  { get; init; }
        public required Boolean                  QR         { get; init; }
        public required Byte                     Opcode     { get; init; }

        /// <summary>
        /// The seven bits between OPCODE and RCODE, which DSO calls Z (§5.4.1).
        /// </summary>
        public required Byte                     Z          { get; init; }
        public required Byte                     RCode      { get; init; }
        public required UInt16                   QdCount    { get; init; }
        public required UInt16                   AnCount    { get; init; }
        public required UInt16                   NsCount    { get; init; }
        public required UInt16                   ArCount    { get; init; }
        public required IReadOnlyList<RawDsoTlv> Tlvs       { get; init; }

        /// <summary>
        /// The message as it was read, which compression pointers point into.
        /// </summary>
        public Byte[] Wire { get; init; } = [];

        /// <summary>
        /// The change notifications of a PUSH (RFC 8765 §6.3.1), each laid out
        /// like a resource record, read from the PUSH TLV that is the Primary
        /// TLV. Names may be compressed "with offsets relative to the beginning
        /// of the DNS message" (§6.3.1), so they are read from <see cref="Wire"/>.
        /// Throws when one runs past the TLV.
        /// </summary>
        public IReadOnlyList<RawPushChange> PushChanges()
        {

            if (PrimaryTlv?.Type != RawDsoType.Push)
                throw new InvalidOperationException($"not a PUSH: {this}");

            var changes = new List<RawPushChange>();
            var offset  = 16;
            var end     = 16 + PrimaryTlv.Data.Length;

            while (offset < end)
            {

                var name = RawDnsReader.ReadName(Wire, ref offset);

                if (offset + 10 > end)
                    throw new InvalidDataException($"a change notification is cut off after its name, at octet {offset} of the message");

                var type   = Be16(Wire, offset);
                var @class = Be16(Wire, offset + 2);
                var ttl    = (UInt32) (Be16(Wire, offset + 4) << 16 | Be16(Wire, offset + 6));
                var rdlen  = Be16(Wire, offset + 8);

                offset += 10;

                if (offset + rdlen > end)
                    throw new InvalidDataException($"a change notification's RDATA of {rdlen} octets runs past the PUSH TLV");

                changes.Add(new RawPushChange(name, type, @class, ttl, Wire[offset..(offset + rdlen)]));

                offset += rdlen;

            }

            return changes;

        }

        private static UInt16 Be16(Byte[] Bytes, Int32 Offset)
            => (UInt16) (Bytes[Offset] << 8 | Bytes[Offset + 1]);

        public RawDsoTlv? PrimaryTlv
            => Tlvs.Count > 0 ? Tlvs[0] : null;


        /// <summary>
        /// Build a DSO message. Everything that RFC 8490 fixes can be set wrong on
        /// purpose: the counts, the Z bits, the OPCODE.
        /// </summary>
        public static Byte[] Build(UInt16                  MessageId,
                                   IEnumerable<RawDsoTlv>  Tlvs,
                                   Boolean                 QR       = false,
                                   Byte                    RCode    = 0,
                                   Byte                    Z        = 0,
                                   Byte                    Opcode   = DSOOpcode,
                                   UInt16                  QdCount  = 0,
                                   UInt16                  AnCount  = 0,
                                   UInt16                  NsCount  = 0,
                                   UInt16                  ArCount  = 0)
        {

            var flags = (UInt16) ((QR ? 0x8000 : 0)        |
                                  ((Opcode & 0x0F) << 11)   |
                                  ((Z      & 0x7F) <<  4)   |
                                  (RCode   & 0x0F));

            var writer = new RawDnsWriter().Header(MessageId, flags, QdCount, AnCount, NsCount, ArCount);

            foreach (var tlv in Tlvs)
                writer.U16(tlv.Type).U16((UInt16) tlv.Data.Length).Bytes(tlv.Data);

            return writer.ToArray();

        }

        /// <summary>
        /// A DSO request: QR zero and a MESSAGE ID that is not (§5.4.1).
        /// </summary>
        public static Byte[] Request(UInt16 MessageId, params RawDsoTlv[] Tlvs)
            => Build(MessageId, Tlvs);

        /// <summary>
        /// A DSO unidirectional message: QR and MESSAGE ID both zero (§5.4.1).
        /// </summary>
        public static Byte[] Unidirectional(params RawDsoTlv[] Tlvs)
            => Build(0, Tlvs);


        /// <summary>
        /// Whether a message is DSO at all: its OPCODE is 6.
        /// </summary>
        public static Boolean IsDso(Byte[] Wire)
            => Wire.Length >= 12 && ((Wire[2] >> 3) & 0x0F) == DSOOpcode;


        /// <summary>
        /// Read a DSO message. A TLV that runs past the end of the message is an
        /// error, not a TLV.
        /// </summary>
        public static RawDsoMessage Parse(Byte[] Wire)
        {

            if (Wire.Length < 12)
                throw new InvalidDataException($"A DSO message has a header of twelve octets, but this one is {Wire.Length} long.");

            static UInt16 U16(Byte[] b, Int32 o)
                => (UInt16) (b[o] << 8 | b[o + 1]);

            var flags = U16(Wire, 2);
            var tlvs  = new List<RawDsoTlv>();
            var pos   = 12;

            while (pos < Wire.Length)
            {

                if (Wire.Length - pos < 4)
                    throw new InvalidDataException($"{Wire.Length - pos} octets after the last TLV, too few for another.");

                var type   = U16(Wire, pos);
                var length = U16(Wire, pos + 2);

                if (Wire.Length - pos - 4 < length)
                    throw new InvalidDataException($"TLV 0x{type:X4} says {length} octets, but {Wire.Length - pos - 4} are left.");

                tlvs.Add(new RawDsoTlv(type, Wire[(pos + 4)..(pos + 4 + length)]));
                pos += 4 + length;

            }

            return new RawDsoMessage {
                       MessageId  = U16(Wire, 0),
                       QR         = (flags & 0x8000) != 0,
                       Opcode     = (Byte) ((flags >> 11) & 0x0F),
                       Z          = (Byte) ((flags >>  4) & 0x7F),
                       RCode      = (Byte)  (flags        & 0x0F),
                       QdCount    = U16(Wire, 4),
                       AnCount    = U16(Wire, 6),
                       NsCount    = U16(Wire, 8),
                       ArCount    = U16(Wire, 10),
                       Tlvs       = tlvs,
                       Wire       = Wire
                   };

        }

        public override String ToString()
            => $"DSO {(QR ? "response" : MessageId == 0 ? "unidirectional" : "request")} id={MessageId} rcode={RCode} [{String.Join(", ", Tlvs)}]";

    }

}
