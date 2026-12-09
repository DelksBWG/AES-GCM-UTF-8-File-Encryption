package delks.testingTink;

import static org.junit.Assert.assertArrayEquals;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import javax.crypto.spec.GCMParameterSpec;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import entities.Arquivo;
import entities.ArquivoCriptografado;
import entities.ChaveCodificar;
import util.Conversao;
import util.PegandoArquivo;

public class FileRoundTripTest {
    @Rule
    public TemporaryFolder temporaryFolder = new TemporaryFolder();

    @Test
    public void preservesLineEndingsAndMissingFinalNewline() throws Exception {
        File file = temporaryFolder.newFile();
        byte[] original = "first\r\nsecond\nthird".getBytes(StandardCharsets.UTF_8);
        Files.write(file.toPath(), original);

        ChaveCodificar key = new ChaveCodificar(Conversao.GerandoChave());
        GCMParameterSpec parameters = Conversao.GerandoGCM(Conversao.GerandoIv().getIV());
        String algorithm = "AES/GCM/NoPadding";

        PegandoArquivo.adquirindo(key, parameters, algorithm,
                new Arquivo(file), new ArquivoCriptografado(file));
        PegandoArquivo.retornando(key, parameters, algorithm,
                new Arquivo(file), new ArquivoCriptografado(file));

        assertArrayEquals(original, Files.readAllBytes(file.toPath()));
    }
}
