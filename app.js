const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const PORT = 3000;

/*
  Esta clave se usa para firmar y verificar los tokens JWT.

  En una aplicación real, esta clave NO debería ir escrita directamente
  en el código. Lo correcto sería guardarla en variables de entorno.
  Pero para esta tarea está bien dejarla aquí para simplificar.
*/
const CLAVE_SECRETA = 'clave_super_secreta_para_la_tarea_m8';

/*
  Este arreglo simula una base de datos.

  Aquí iremos guardando los usuarios registrados durante la ejecución
  del servidor. Si reinicias la app, este arreglo se vacía.
  Eso está bien para esta tarea, porque el objetivo es practicar
  autenticación, no persistencia real.
*/
const usuarios = [];

/*
  Middleware para permitir que Express entienda cuerpos JSON.

  Gracias a esto, cuando enviemos datos desde fetch o Postman,
  podremos leerlos usando req.body.
*/
app.use(express.json());

/*
  Middleware para servir archivos estáticos desde la carpeta public.

  Esto permite abrir en el navegador archivos como:
  - /registro.html
  - /inicio-sesion.html
  - /cliente.js
*/
app.use(express.static(path.join(__dirname, 'public')));

/*
  Ruta base de prueba.
  Sirve para confirmar rápidamente que el servidor está funcionando.
*/
app.get('/', (req, res) => {
  res.send('Servidor de autenticación funcionando correctamente');
});

/*
  ============================================
  RUTA: REGISTRO DE USUARIO
  ============================================

  Esta ruta recibe:
  - nombreUsuario
  - contrasena

  Flujo:
  1. Validar que ambos campos existan
  2. Revisar si el usuario ya fue registrado
  3. Encriptar la contraseña con bcrypt
  4. Guardar el nuevo usuario en el arreglo
  5. Responder con éxito
*/
app.post('/registro', async (req, res) => {
  try {
    const { nombreUsuario, contrasena } = req.body;

    // Validamos que lleguen ambos datos
    if (!nombreUsuario || !contrasena) {
      return res.status(400).json({
        error: 'El nombre de usuario y la contraseña son obligatorios'
      });
    }

    /*
      Revisamos si ya existe un usuario con ese nombre.

      Usamos find para buscar dentro del arreglo de usuarios.
      Si lo encuentra, devolvemos error 409 porque el recurso
      ya existe o entra en conflicto.
    */
    const usuarioExistente = usuarios.find(
      usuario => usuario.nombreUsuario === nombreUsuario
    );

    if (usuarioExistente) {
      return res.status(409).json({
        error: 'Ese nombre de usuario ya está registrado'
      });
    }

    /*
      Encriptamos la contraseña antes de guardarla.

      Nunca deberíamos guardar contraseñas en texto plano.
      bcrypt.hash genera una versión protegida de la contraseña.

      El número 10 representa las "salt rounds", es decir,
      el nivel de complejidad del hash.
    */
    const contrasenaEncriptada = await bcrypt.hash(contrasena, 10);

    /*
      Creamos el nuevo objeto usuario.

      Guardamos el nombre de usuario y la contraseña encriptada.
      No guardamos la contraseña original.
    */
    const nuevoUsuario = {
      nombreUsuario,
      contrasena: contrasenaEncriptada
    };

    // Guardamos el usuario en nuestro arreglo simulado
    usuarios.push(nuevoUsuario);

    // Respuesta exitosa
    res.status(201).json({
      mensaje: 'Usuario registrado exitosamente'
    });

  } catch (error) {
    res.status(500).json({
      error: 'Ocurrió un error al registrar el usuario'
    });
  }
});

/*
  ============================================
  RUTA: INICIO DE SESIÓN
  ============================================

  Esta ruta recibe:
  - nombreUsuario
  - contrasena

  Flujo:
  1. Buscar si el usuario existe
  2. Comparar la contraseña ingresada con la encriptada
  3. Si coincide, generar un token JWT
  4. Devolver el token al cliente
*/
app.post('/inicio-sesion', async (req, res) => {
  try {
    const { nombreUsuario, contrasena } = req.body;

    // Buscamos el usuario por nombre
    const usuarioEncontrado = usuarios.find(
      usuario => usuario.nombreUsuario === nombreUsuario
    );

    /*
      Si el usuario no existe, devolvemos 401.
      401 significa que la autenticación falló.
    */
    if (!usuarioEncontrado) {
      return res.status(401).json({
        error: 'Credenciales inválidas'
      });
    }

    /*
      Comparamos la contraseña escrita por el usuario
      con la contraseña encriptada que está guardada.

      bcrypt.compare devuelve true si coinciden.
    */
    const contrasenaValida = await bcrypt.compare(
      contrasena,
      usuarioEncontrado.contrasena
    );

    if (!contrasenaValida) {
      return res.status(401).json({
        error: 'Credenciales inválidas'
      });
    }

    /*
      Creamos la carga útil (payload) del token.

      Aquí ponemos la información que queremos incluir
      dentro del JWT. No se debe incluir información sensible.
    */
    const payload = {
      nombreUsuario: usuarioEncontrado.nombreUsuario,
      rol: 'usuario'
    };

    /*
      Firmamos el token con jwt.sign()

      - payload: datos que llevará el token
      - CLAVE_SECRETA: clave para firmarlo
      - expiresIn: tiempo de expiración
    */
    const token = jwt.sign(payload, CLAVE_SECRETA, {
      expiresIn: '1h'
    });

    // Devolvemos el token al cliente
    res.status(200).json({
      mensaje: 'Inicio de sesión exitoso',
      token
    });

  } catch (error) {
    res.status(500).json({
      error: 'Ocurrió un error al iniciar sesión'
    });
  }
});

/*
  ============================================
  MIDDLEWARE: VERIFICAR TOKEN
  ============================================

  Este middleware protege rutas privadas.

  Lo que hace:
  1. Revisa si el cliente envió el header Authorization
  2. Extrae el token
  3. Verifica si el token es válido
  4. Si es válido, deja pasar a la siguiente función
  5. Si no es válido, corta la petición con error
*/
function verificarToken(req, res, next) {
  /*
    El token normalmente viene así:
    Authorization: Bearer eyJhbGciOi...

    Por eso primero obtenemos el header completo.
  */
  const encabezadoAutorizacion = req.headers['authorization'];

  /*
    Si no existe el encabezado o no comienza con Bearer,
    significa que el cliente no está enviando el token
    correctamente.
  */
  if (
    !encabezadoAutorizacion ||
    !encabezadoAutorizacion.startsWith('Bearer ')
  ) {
    return res.status(403).json({
      error: 'Acceso denegado. Debes enviar un token válido'
    });
  }

  /*
    Extraemos solo el token.
    split(' ') divide el texto en dos partes:
    ["Bearer", "token"]
  */
  const token = encabezadoAutorizacion.split(' ')[1];

  try {
    /*
      Verificamos el token usando la misma clave secreta
      con la que fue firmado.

      Si el token está bien, jwt.verify devuelve el payload.
      Lo guardamos en req.usuario para usarlo más adelante.
    */
    const payloadDecodificado = jwt.verify(token, CLAVE_SECRETA);

    req.usuario = payloadDecodificado;

    // Dejamos continuar a la siguiente función de la ruta
    next();

  } catch (error) {
    return res.status(403).json({
      error: 'Token inválido o expirado'
    });
  }
}

/*
  ============================================
  RUTA PROTEGIDA: PERFIL
  ============================================

  Esta ruta solo debería responder si el token es válido.

  Como usamos verificarToken antes del controlador,
  solo se ejecutará si el usuario está autenticado.
*/
app.get('/perfil', verificarToken, (req, res) => {
  res.status(200).json({
    mensaje: 'Acceso concedido al perfil del usuario',
    usuario: req.usuario
  });
});

/*
  Finalmente, levantamos el servidor.
*/
app.listen(PORT, () => {
  console.log(`Servidor corriendo en http://localhost:${PORT}`);
});