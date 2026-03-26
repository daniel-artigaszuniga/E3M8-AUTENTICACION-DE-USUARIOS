/*
  Este archivo maneja toda la lógica del lado del cliente.

  Su objetivo es:
  - enviar datos de registro al servidor
  - enviar datos de login al servidor
  - guardar el token JWT en localStorage
  - usar ese token para acceder a la ruta protegida /perfil

  Como este mismo archivo se carga tanto en registro.html
  como en inicio-sesion.html, primero verificamos si existen
  los elementos antes de trabajar con ellos.
*/

// Elementos del formulario de registro
const formularioRegistro = document.getElementById('formularioRegistro');
const mensajeRegistro = document.getElementById('mensajeRegistro');

// Elementos del formulario de inicio de sesión
const formularioInicioSesion = document.getElementById('formularioInicioSesion');
const mensajeInicioSesion = document.getElementById('mensajeInicioSesion');
const botonVerPerfil = document.getElementById('botonVerPerfil');
const resultadoPerfil = document.getElementById('resultadoPerfil');

/*
  ============================================
  LÓGICA DE REGISTRO
  ============================================
*/
if (formularioRegistro) {
  formularioRegistro.addEventListener('submit', async (event) => {
    // Evita que el formulario recargue la página
    event.preventDefault();

    // Leemos los valores escritos por el usuario
    const nombreUsuario = document.getElementById('nombreUsuarioRegistro').value;
    const contrasena = document.getElementById('contrasenaRegistro').value;

    try {
      /*
        Enviamos una petición POST al endpoint /registro.

        - headers: indicamos que el cuerpo va en JSON
        - body: convertimos el objeto JavaScript a texto JSON
      */
      const respuesta = await fetch('/registro', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          nombreUsuario,
          contrasena
        })
      });

      // Convertimos la respuesta a JSON para leer sus datos
      const datos = await respuesta.json();

      /*
        Si la respuesta no fue exitosa, mostramos el error
        enviado por el servidor.
      */
      if (!respuesta.ok) {
        mensajeRegistro.textContent = datos.error;
        return;
      }

      // Si todo salió bien, mostramos mensaje y limpiamos formulario
      mensajeRegistro.textContent = datos.mensaje;
      formularioRegistro.reset();

    } catch (error) {
      mensajeRegistro.textContent = 'Error de conexión al intentar registrar';
    }
  });
}

/*
  ============================================
  LÓGICA DE INICIO DE SESIÓN
  ============================================
*/
if (formularioInicioSesion) {
  formularioInicioSesion.addEventListener('submit', async (event) => {
    event.preventDefault();

    const nombreUsuario = document.getElementById('nombreUsuarioLogin').value;
    const contrasena = document.getElementById('contrasenaLogin').value;

    try {
      /*
        Enviamos una petición POST al endpoint /inicio-sesion
        con el usuario y contraseña.
      */
      const respuesta = await fetch('/inicio-sesion', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          nombreUsuario,
          contrasena
        })
      });

      const datos = await respuesta.json();

      if (!respuesta.ok) {
        mensajeInicioSesion.textContent = datos.error;
        return;
      }

      /*
        Guardamos el token en localStorage.

        Esto nos permite reutilizarlo después para acceder
        a rutas protegidas sin tener que volver a iniciar sesión
        en cada petición.
      */
      localStorage.setItem('token', datos.token);

      mensajeInicioSesion.textContent = 'Inicio de sesión exitoso. Token guardado correctamente.';
      formularioInicioSesion.reset();

    } catch (error) {
      mensajeInicioSesion.textContent = 'Error de conexión al intentar iniciar sesión';
    }
  });
}

/*
  ============================================
  LÓGICA PARA ACCEDER A /perfil
  ============================================
*/
if (botonVerPerfil) {
  botonVerPerfil.addEventListener('click', async () => {
    /*
      Recuperamos el token guardado en localStorage.

      Si el usuario no ha iniciado sesión antes,
      esto probablemente será null.
    */
    const token = localStorage.getItem('token');

    if (!token) {
      resultadoPerfil.textContent = 'No hay token guardado. Primero debes iniciar sesión.';
      return;
    }

    try {
      /*
        Enviamos una petición GET a /perfil.

        Lo importante aquí es incluir el header Authorization
        con el formato:
        Bearer TU_TOKEN
      */
      const respuesta = await fetch('/perfil', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${token}`
        }
      });

      const datos = await respuesta.json();

      if (!respuesta.ok) {
        resultadoPerfil.textContent = datos.error;
        return;
      }

      /*
        JSON.stringify con null, 2 permite mostrar el objeto
        bonito y ordenado en pantalla.
      */
      resultadoPerfil.textContent = JSON.stringify(datos, null, 2);

    } catch (error) {
      resultadoPerfil.textContent = 'Error de conexión al intentar obtener el perfil';
    }
  });
}