/*
 * Android-compatible Procyon bootstrap.
 * Based on Procyon 0.6.0 BuiltinTypes (Apache License 2.0).
 * Android app resources include java/lang/Object.class and java/lang/Class.class.
 */
package com.strobel.assembler.metadata;

import com.strobel.util.ContractUtils;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;

public final class BuiltinTypes {
    public static final TypeDefinition Boolean;
    public static final TypeDefinition Byte;
    public static final TypeDefinition Character;
    public static final TypeDefinition Short;
    public static final TypeDefinition Integer;
    public static final TypeDefinition Long;
    public static final TypeDefinition Float;
    public static final TypeDefinition Double;
    public static final TypeDefinition Void;
    public static final TypeDefinition Object;
    public static final TypeDefinition Bottom;
    public static final TypeDefinition Null;
    public static final TypeDefinition Class;
    public static final TypeDefinition Record;

    private static final class AndroidResourceTypeLoader implements ITypeLoader {
        @Override
        public boolean tryLoadType(final String internalName, final Buffer buffer) {
            final String name = internalName + ".class";
            InputStream stream = null;
            try {
                final ClassLoader loader = BuiltinTypes.class.getClassLoader();
                stream = loader == null ? null : loader.getResourceAsStream(name);
                if (stream == null) stream = BuiltinTypes.class.getResourceAsStream("/" + name);
                if (stream == null) return false;
                final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                final byte[] chunk = new byte[8192];
                int n;
                while ((n = stream.read(chunk)) != -1) bytes.write(chunk, 0, n);
                final byte[] data = bytes.toByteArray();
                buffer.reset(data.length);
                System.arraycopy(data, 0, buffer.array(), 0, data.length);
                buffer.position(0);
                return data.length != 0;
            } catch (Exception ignored) {
                return false;
            } finally {
                if (stream != null) try { stream.close(); } catch (Exception ignored) { }
            }
        }
    }

    static {
        Boolean = new PrimitiveType(JvmType.Boolean);
        Byte = new PrimitiveType(JvmType.Byte);
        Character = new PrimitiveType(JvmType.Character);
        Short = new PrimitiveType(JvmType.Short);
        Integer = new PrimitiveType(JvmType.Integer);
        Long = new PrimitiveType(JvmType.Long);
        Float = new PrimitiveType(JvmType.Float);
        Double = new PrimitiveType(JvmType.Double);
        Void = new PrimitiveType(JvmType.Void);
        Bottom = BottomType.INSTANCE;
        Null = NullType.INSTANCE;

        final Buffer buffer = new Buffer();
        final ITypeLoader loader = new AndroidResourceTypeLoader();
        if (!loader.tryLoadType("java/lang/Object", buffer)) throw Error.couldNotLoadObjectType();

        final MetadataSystem metadata = MetadataSystem.instance();
        Bottom.setResolver(metadata);
        Null.setResolver(metadata);
        Object = ClassFileReader.readClass(metadata, buffer);

        buffer.reset();
        if (!loader.tryLoadType("java/lang/Class", buffer)) throw Error.couldNotLoadClassType();
        Class = ClassFileReader.readClass(metadata, buffer);

        buffer.reset();
        if (loader.tryLoadType("java/lang/Record", buffer)) {
            Record = ClassFileReader.readClass(metadata, buffer);
        } else {
            Record = RecordTypeDefinition.INSTANCE;
        }
    }

    public static TypeDefinition fromPrimitiveTypeCode(final int code) {
        switch (code) {
            case 4: return Boolean;
            case 8: return Byte;
            case 9: return Short;
            case 10: return Integer;
            case 11: return Long;
            case 5: return Character;
            case 6: return Float;
            case 7: return Double;
            default: throw ContractUtils.unreachable();
        }
    }
}
